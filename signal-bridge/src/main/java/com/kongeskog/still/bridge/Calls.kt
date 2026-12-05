package com.kongeskog.still.bridge

import android.content.Context
import android.media.AudioAttributes
import android.media.AudioDeviceInfo
import android.media.AudioFocusRequest
import android.media.AudioManager
import android.media.Ringtone
import android.media.RingtoneManager
import android.media.ToneGenerator
import android.os.PowerManager
import android.util.Log
import com.kongeskog.still.bridge.rust.FfiCallHangupKind
import com.kongeskog.still.bridge.rust.FfiIncomingCall
import com.kongeskog.still.bridge.rust.StillCore
import org.signal.ringrtc.AudioConfig
import org.signal.ringrtc.CallId
import org.signal.ringrtc.CallManager
import org.signal.ringrtc.CallSummary
import org.signal.ringrtc.CameraControl
import org.signal.ringrtc.HttpHeader
import org.signal.ringrtc.NetworkRoute
import org.signal.ringrtc.Remote
import org.signal.ringrtc.VideoConfig
import org.webrtc.CapturerObserver
import org.webrtc.EglBase
import org.webrtc.PeerConnection
import org.webrtc.VideoSink
import java.security.SecureRandom
import java.time.Instant
import java.util.UUID
import java.util.concurrent.Executors

enum class CallPhase { Idle, Incoming, Calling, Ringing, Connecting, Active }

/** The one call Still can be in. [connectedAt] is set once both sides can hear each other. */
data class CallState(
    val phase: CallPhase = CallPhase.Idle,
    val threadId: Long = 0,
    val name: String = "",
    val connectedAt: Long? = null,
    val muted: Boolean = false,
    val speaker: Boolean = false,
)

/**
 * One-to-one voice calls on Signal's calling engine, RingRTC.
 *
 * RingRTC handles WebRTC media on Android while all Signal signaling encryption, TURN server
 * discovery, and identity-key lookup run inside Rust [StillCore]. No video, no group calls.
 */
internal class Calls(
    private val context: Context,
    private val core: StillCore,
    private val selfAci: String,
    private val selfDeviceId: Int,
    private val onState: (CallState) -> Unit,
) : CallManager.Observer {

    private class Peer(val aci: String, val threadId: Long, val name: String, var callId: CallId) : Remote {
        override fun recipientEquals(other: Remote): Boolean = other is Peer && other.aci == aci
    }

    // RingRTC is not thread-safe; everything that touches it runs on this single thread.
    private val executor = Executors.newSingleThreadExecutor { Thread(it, "still-call").apply { isDaemon = true } }
    // Ordered signaling sender so ICE candidates / hangup cannot overtake Offer/Answer.
    private val signalingExecutor = Executors.newSingleThreadExecutor { Thread(it, "still-call-sig").apply { isDaemon = true } }
    // Dedicated IO worker for TURN server fetches so `executor` never stalls for 20 s.
    private val ioExecutor = Executors.newSingleThreadExecutor { Thread(it, "still-call-io").apply { isDaemon = true } }

    private val audio = context.getSystemService(AudioManager::class.java)
    private val callWakeLock = context.getSystemService(PowerManager::class.java)
        .newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "still:call")
        .apply { setReferenceCounted(false) }
    private val audioFocusRequest = AudioFocusRequest.Builder(AudioManager.AUDIOFOCUS_GAIN_TRANSIENT)
        .setAudioAttributes(
            AudioAttributes.Builder()
                .setUsage(AudioAttributes.USAGE_VOICE_COMMUNICATION)
                .setContentType(AudioAttributes.CONTENT_TYPE_SPEECH)
                .build(),
        )
        .setOnAudioFocusChangeListener { }
        .build()

    private val manager: CallManager? = try {
        CallManager.initialize(context, EngineLog, emptyMap())
        CallManager.createCallManager(this)?.also { it.setSelfUuid(UUID.fromString(selfAci)) }
    } catch (t: Throwable) {
        Log.w(TAG, "Calling engine unavailable: ${t.javaClass.simpleName}")
        null
    }
    private val egl: EglBase? by lazy { try { EglBase.create() } catch (t: Throwable) { null } }
    private var peer: Peer? = null
    private var state = CallState()
    private var ringtone: Ringtone? = null
    private var ringback: ToneGenerator? = null

    private fun update(change: (CallState) -> CallState) {
        state = change(state)
        onState(state)
    }

    private fun run(what: String, block: (CallManager) -> Unit) = executor.execute {
        try {
            manager?.let(block)
        } catch (t: Throwable) {
            Log.w(TAG, "$what failed: ${t.javaClass.simpleName}")
        }
    }

    private fun peerFor(aci: String, callId: Long): Peer? {
        val info = core.callPeerForAci(aci) ?: return null
        if (info.blocked) return null
        return Peer(info.aci, info.threadId, info.name, CallId(callId))
    }

    /** Signalling decoded by Rust `still-core` from an incoming Signal `CallMessage`. */
    fun received(call: FfiIncomingCall) = run("Call signalling") { engine ->
        val aci = call.senderAci
        val senderDevice = call.senderDeviceId
        val peerMatch = peer?.aci == aci
        Log.i(
            TAG,
            "Incoming call sig: offer=${call.offer != null} answer=${call.answer != null} ice=${call.iceUpdates.size} hangup=${call.hangup?.kind} busy=${call.busyCallId != null} dev=$senderDevice peerMatch=$peerMatch",
        )
        call.offer?.let { offer ->
            val remote = peerFor(aci, offer.callId) ?: run {
                Log.w(TAG, "Dropping offer: peer lookup failed or blocked")
                return@let
            }
            val keys = core.callIdentityKeys(aci) ?: run {
                Log.w(TAG, "Dropping offer: identity keys missing")
                return@let
            }
            val type = if (offer.video) CallManager.CallMediaType.VIDEO_CALL else CallManager.CallMediaType.AUDIO_CALL
            val wasIdle = peer == null
            if (wasIdle) peer = remote
            try {
                engine.receivedOffer(
                    remote.callId, remote, senderDevice, offer.opaque, call.ageSeconds, type,
                    selfDeviceId, keys.remotePublicKey32, keys.localPublicKey32,
                )
            } catch (t: Throwable) {
                Log.w(TAG, "Receiving call offer failed: ${t.javaClass.simpleName}")
                if (wasIdle && peer === remote) peer = null
                return@let
            }
        }
        val current = peer?.takeIf { it.aci == aci }
        call.answer?.let { answer ->
            val remote = current ?: run {
                Log.w(TAG, "Dropping answer: no matching active peer")
                return@let
            }
            val keys = core.callIdentityKeys(aci) ?: run {
                Log.w(TAG, "Dropping answer: identity keys missing")
                return@let
            }
            engine.receivedAnswer(
                CallId(answer.callId), remote, senderDevice, answer.opaque,
                keys.remotePublicKey32, keys.localPublicKey32,
            )
        }
        if (call.iceUpdates.isNotEmpty()) {
            val id = call.iceUpdates.first().callId
            val remote = current ?: peerFor(aci, id)
            if (remote != null) {
                engine.receivedIceCandidates(CallId(id), remote, senderDevice, call.iceUpdates.map { it.opaque })
            }
        }
        call.hangup?.let { hangup ->
            val remote = current ?: peerFor(aci, hangup.callId) ?: return@let
            val type = when (hangup.kind) {
                FfiCallHangupKind.ACCEPTED -> CallManager.HangupType.ACCEPTED
                FfiCallHangupKind.DECLINED -> CallManager.HangupType.DECLINED
                FfiCallHangupKind.BUSY -> CallManager.HangupType.BUSY
                FfiCallHangupKind.NEED_PERMISSION -> CallManager.HangupType.NEED_PERMISSION
                FfiCallHangupKind.NORMAL -> CallManager.HangupType.NORMAL
            }
            engine.receivedHangup(CallId(hangup.callId), remote, senderDevice, type, hangup.deviceId)
        }
        call.busyCallId?.let { busyId ->
            current?.let { engine.receivedBusy(CallId(busyId), it, senderDevice) }
        }
    }

    /** Starts a voice call to the person a conversation is with. */
    fun start(threadId: Long) = executor.execute {
        val engine = manager ?: return@execute
        if (peer != null) return@execute
        val info = try { core.callPeerForThread(threadId) } catch (_: Throwable) { null } ?: return@execute
        if (info.aci == selfAci || info.blocked) return@execute
        val remote = Peer(info.aci, threadId, info.name, CallId(SecureRandom().nextLong()))
        peer = remote
        configureCallAudio(speaker = false)
        update { CallState(CallPhase.Calling, threadId, remote.name) }
        try {
            engine.call(remote, CallManager.CallMediaType.AUDIO_CALL, selfDeviceId)
        } catch (t: Throwable) {
            Log.w(TAG, "Starting a call failed: ${t.javaClass.simpleName}")
            ended()
        }
    }

    fun accept() = executor.execute {
        val engine = manager ?: run { ended(); return@execute }
        val remote = peer ?: return@execute
        stopRinging()
        configureCallAudio(speaker = state.speaker)
        update { it.copy(phase = CallPhase.Connecting) }
        try {
            engine.acceptCall(remote.callId)
        } catch (t: Throwable) {
            Log.w(TAG, "Answering failed: ${t.javaClass.simpleName}")
            ended()
        }
    }

    /** Declines a ringing call or ends the one in progress. */
    fun hangUp() = executor.execute {
        val engine = manager
        if (peer == null && state.phase == CallPhase.Idle) return@execute
        if (engine == null) {
            ended()
            return@execute
        }
        try {
            engine.hangup()
        } catch (t: Throwable) {
            Log.w(TAG, "Hanging up failed: ${t.javaClass.simpleName}")
            ended()
        }
    }

    fun setMuted(muted: Boolean) = run("Muting") { engine ->
        engine.setAudioEnable(!muted)
        update { it.copy(muted = muted) }
    }

    fun setSpeaker(on: Boolean) = executor.execute {
        applySpeakerRouting(on)
        update { it.copy(speaker = on) }
    }

    fun close() = executor.execute {
        if (peer != null || state.phase != CallPhase.Idle) {
            try { manager?.hangup() } catch (_: Throwable) { }
            ended()
        }
        try { manager?.close() } catch (_: Throwable) { }
        signalingExecutor.shutdown()
        ioExecutor.shutdown()
    }

    private fun configureCallAudio(speaker: Boolean) {
        audio.requestAudioFocus(audioFocusRequest)
        audio.mode = AudioManager.MODE_IN_COMMUNICATION
        applySpeakerRouting(speaker)
    }

    private fun applySpeakerRouting(speaker: Boolean) {
        try {
            if (speaker) {
                val device = audio.availableCommunicationDevices
                    .firstOrNull { it.type == AudioDeviceInfo.TYPE_BUILTIN_SPEAKER }
                if (device != null) {
                    audio.setCommunicationDevice(device)
                } else {
                    @Suppress("DEPRECATION")
                    audio.isSpeakerphoneOn = true
                }
            } else {
                audio.clearCommunicationDevice()
                @Suppress("DEPRECATION")
                audio.isSpeakerphoneOn = false
            }
        } catch (_: Throwable) {
            @Suppress("DEPRECATION")
            audio.isSpeakerphoneOn = speaker
        }
    }

    // RingRTC CallManager.Observer callbacks

    override fun onStartCall(remote: Remote?, callId: CallId, isOutgoing: Boolean?, mediaType: CallManager.CallMediaType?) {
        val current = remote as? Peer ?: return
        executor.execute {
            current.callId = callId
            peer = current
            callWakeLock.acquire(2 * 3600_000L)
            ioExecutor.execute {
                val servers = try {
                    core.fetchTurnServers().flatMap { info ->
                        info.urlsWithIps.map { url ->
                            PeerConnection.IceServer.builder(url).apply {
                                info.username?.let(::setUsername)
                                info.password?.let(::setPassword)
                                info.hostname?.let(::setHostname)
                            }.createIceServer()
                        } + info.urls.map { url ->
                            PeerConnection.IceServer.builder(url).apply {
                                info.username?.let(::setUsername)
                                info.password?.let(::setPassword)
                            }.createIceServer()
                        }
                    }
                } catch (t: Throwable) {
                    Log.w(TAG, "TURN server lookup failed: ${t.javaClass.simpleName}")
                    emptyList()
                }
                Log.i(TAG, "onStartCall: outgoing=$isOutgoing turnServers=${servers.size}")
                executor.execute {
                    if (peer?.callId != callId) return@execute
                    try {
                        manager?.proceed(
                            callId, context, egl ?: throw IllegalStateException("No graphics context"),
                            AudioConfig(), VideoConfig(), NoVideo, NoVideo, NoCamera, servers,
                            false, CallManager.DataMode.NORMAL, null, 0.toByte(), false, null,
                        )
                    } catch (t: Throwable) {
                        Log.w(TAG, "Could not set up the call: ${t.javaClass.simpleName}")
                        try { manager?.drop(callId) } catch (_: Throwable) { }
                        ended()
                    }
                }
            }
        }
    }

    override fun onCallEvent(remote: Remote?, event: CallManager.CallEvent) {
        val current = remote as? Peer ?: return
        Log.i(TAG, "Call event ${event.name}")
        executor.execute {
            when (event) {
                CallManager.CallEvent.LOCAL_RINGING -> {
                    update { CallState(CallPhase.Incoming, current.threadId, current.name) }
                    startRinging()
                    Notifier.incomingCall(context, current.threadId, current.name)
                }
                CallManager.CallEvent.REMOTE_RINGING -> {
                    update { it.copy(phase = CallPhase.Ringing) }
                    startRingback()
                }
                CallManager.CallEvent.LOCAL_CONNECTED, CallManager.CallEvent.REMOTE_CONNECTED -> {
                    stopRinging()
                    configureCallAudio(speaker = state.speaker)
                    try { manager?.setAudioEnable(!state.muted) } catch (_: Throwable) { }
                    if (state.connectedAt == null) update { it.copy(phase = CallPhase.Active, connectedAt = System.currentTimeMillis()) }
                }
                else -> Unit
            }
        }
    }

    override fun onCallEnded(remote: Remote?, reason: CallManager.CallEndReason, summary: CallSummary) {
        Log.i(TAG, "Call ended: ${reason.name}")
        executor.execute {
            if (remote is Peer && peer != null && remote !== peer && remote.callId != peer?.callId) return@execute
            ended()
        }
    }

    private fun ended() {
        stopRinging()
        Notifier.cancelCall(context)
        applySpeakerRouting(false)
        audio.mode = AudioManager.MODE_NORMAL
        audio.abandonAudioFocusRequest(audioFocusRequest)
        if (callWakeLock.isHeld) callWakeLock.release()
        peer = null
        update { CallState() }
    }

    override fun onCallConcluded(remote: Remote?) = Unit
    override fun onNetworkRouteChanged(remote: Remote?, route: NetworkRoute?) = Unit
    override fun onAudioLevels(remote: Remote?, captured: Int, received: Int) = Unit
    override fun onLowBandwidthForVideo(remote: Remote?, recovered: Boolean) = Unit

    private fun sendAsync(kind: String, callId: CallId, remote: Remote?, deliver: (Peer) -> Boolean) {
        val current = remote as? Peer ?: return
        signalingExecutor.execute {
            val ok = try {
                deliver(current)
            } catch (t: Throwable) {
                Log.w(TAG, "Call signalling ($kind) not sent: ${t.javaClass.simpleName}")
                false
            }
            Log.i(TAG, "Call signalling ($kind): ok=$ok")
            run("Reporting a send") { if (ok) it.messageSent(callId) else it.messageSendFailure(callId) }
        }
    }

    private fun target(device: Int?, broadcast: Boolean?): Int? = if (broadcast == true) null else device

    override fun onSendOffer(callId: CallId, remote: Remote?, device: Int?, broadcast: Boolean?, opaque: ByteArray, mediaType: CallManager.CallMediaType?) {
        val video = mediaType == CallManager.CallMediaType.VIDEO_CALL
        sendAsync("offer", callId, remote) { core.sendCallOffer(it.aci, callId.longValue(), video, opaque, target(device, broadcast)) }
    }

    override fun onSendAnswer(callId: CallId, remote: Remote?, device: Int?, broadcast: Boolean?, opaque: ByteArray) {
        sendAsync("answer", callId, remote) { core.sendCallAnswer(it.aci, callId.longValue(), opaque, target(device, broadcast)) }
    }

    override fun onSendIceCandidates(callId: CallId, remote: Remote?, device: Int?, broadcast: Boolean?, candidates: MutableList<ByteArray>) {
        val copy = candidates.toList()
        sendAsync("ice(${copy.size})", callId, remote) { core.sendCallIceUpdates(it.aci, callId.longValue(), copy, target(device, broadcast)) }
    }

    override fun onSendHangup(callId: CallId, remote: Remote?, device: Int?, broadcast: Boolean?, type: CallManager.HangupType?, deviceId: Int?) {
        val kind = when (type) {
            CallManager.HangupType.ACCEPTED -> FfiCallHangupKind.ACCEPTED
            CallManager.HangupType.DECLINED -> FfiCallHangupKind.DECLINED
            CallManager.HangupType.BUSY -> FfiCallHangupKind.BUSY
            CallManager.HangupType.NEED_PERMISSION -> FfiCallHangupKind.NEED_PERMISSION
            else -> FfiCallHangupKind.NORMAL
        }
        sendAsync("hangup($kind)", callId, remote) { core.sendCallHangup(it.aci, callId.longValue(), kind, deviceId ?: 0, target(device, broadcast)) }
    }

    override fun onSendBusy(callId: CallId, remote: Remote?, device: Int?, broadcast: Boolean?) {
        sendAsync("busy", callId, remote) { core.sendCallBusy(it.aci, callId.longValue(), target(device, broadcast)) }
    }

    // Group calls and call links are not supported.
    override fun onSendCallMessage(recipient: UUID, message: ByteArray, urgency: CallManager.CallMessageUrgency) = Unit
    override fun onSendCallMessageToGroup(groupId: ByteArray, message: ByteArray, urgency: CallManager.CallMessageUrgency, overrideRecipients: MutableList<UUID>) = Unit
    override fun onSendCallMessageToAdhocGroup(message: ByteArray, urgency: CallManager.CallMessageUrgency, expiration: Instant, recipients: MutableMap<UUID, ByteArray>) = Unit
    override fun onSendHttpRequest(requestId: Long, url: String, method: CallManager.HttpMethod, headers: MutableList<HttpHeader>?, body: ByteArray?) =
        run("Refusing a group call request") { it.httpRequestFailed(requestId) }
    override fun onGroupCallRingUpdate(groupId: ByteArray, ringId: Long, sender: UUID, update: CallManager.RingUpdate?) = Unit

    private fun startRinging() {
        if (ringtone != null) return
        try {
            ringtone = RingtoneManager.getRingtone(context, RingtoneManager.getDefaultUri(RingtoneManager.TYPE_RINGTONE))?.apply {
                audioAttributes = AudioAttributes.Builder().setUsage(AudioAttributes.USAGE_NOTIFICATION_RINGTONE).build()
                isLooping = true
                play()
            }
        } catch (t: Throwable) {
            Log.w(TAG, "No ringtone: ${t.javaClass.simpleName}")
        }
    }

    private fun startRingback() {
        if (ringback != null) return
        try {
            ringback = ToneGenerator(AudioManager.STREAM_VOICE_CALL, 70).apply {
                startTone(ToneGenerator.TONE_SUP_RINGTONE)
            }
        } catch (t: Throwable) {
            Log.w(TAG, "No ringback tone: ${t.javaClass.simpleName}")
        }
    }

    private fun stopRinging() {
        try { ringtone?.stop() } catch (_: Throwable) { }
        ringtone = null
        try { ringback?.stopTone() } catch (_: Throwable) { }
        try { ringback?.release() } catch (_: Throwable) { }
        ringback = null
    }

    private object NoVideo : VideoSink { override fun onFrame(frame: org.webrtc.VideoFrame?) = Unit }

    private object NoCamera : CameraControl {
        // RingRTC requires a (disabled) video track in 1:1 offers so the outgoing SDP populates
        // video codec fields (`connection.rs:659`); returning true creates a disabled VideoTrack
        // without ever opening a camera or producing frames.
        override fun hasCapturer() = true
        override fun initCapturer(observer: CapturerObserver) = Unit
        override fun setEnabled(enabled: Boolean) = Unit
        override fun flip() = Unit
        override fun setOrientation(orientation: Int?) = Unit
    }

    private object EngineLog : org.signal.ringrtc.Log.Logger {
        private val uuidRegex = Regex("[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
        private val ipv4Regex = Regex("\\b(?:\\d{1,3}\\.){3}\\d{1,3}\\b")

        private fun sanitize(message: String?): String =
            (message ?: "").replace(uuidRegex, "<uuid>").replace(ipv4Regex, "<ip>").take(200)

        override fun v(tag: String?, message: String?, t: Throwable?) = Unit
        override fun d(tag: String?, message: String?, t: Throwable?) = Unit
        override fun i(tag: String?, message: String?, t: Throwable?) = Unit
        override fun w(tag: String?, message: String?, t: Throwable?) { Log.w(TAG, "engine warning in $tag: ${sanitize(message)}") }
        override fun e(tag: String?, message: String?, t: Throwable?) { Log.e(TAG, "engine error in $tag: ${sanitize(message)} ${t?.javaClass?.simpleName ?: ""}") }
    }

    private companion object {
        const val TAG = "StillCall"
    }
}
