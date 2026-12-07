package com.kongeskog.still

import android.content.Intent
import android.os.Bundle
import com.kongeskog.still.bridge.ConnectionService
import androidx.activity.ComponentActivity
import androidx.activity.compose.BackHandler
import androidx.activity.compose.setContent
import androidx.compose.foundation.IndicationNodeFactory
import androidx.compose.foundation.LocalIndication
import androidx.compose.foundation.interaction.InteractionSource
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.ui.Modifier
import androidx.compose.ui.node.DelegatableNode
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import com.mudita.mmd.ThemeMMD
import com.kongeskog.still.bridge.LinkDeviceResult
import com.kongeskog.still.bridge.LinkState
import com.kongeskog.still.bridge.SignalClient
import com.kongeskog.still.bridge.Spike
import com.kongeskog.still.ui.CheckLine
import com.kongeskog.still.ui.LinkScreen
import com.kongeskog.still.ui.LinkUi
import android.text.format.DateUtils
import com.kongeskog.still.bridge.MessageStatus
import com.kongeskog.still.ui.BubbleItem
import com.kongeskog.still.ui.ConversationListScreen
import com.kongeskog.still.ui.ConversationScreen
import com.kongeskog.still.ui.ThreadItem
import com.kongeskog.still.ui.ContactItem
import com.kongeskog.still.ui.ContactsScreen
import com.kongeskog.still.ui.SettingsScreen
import com.kongeskog.still.ui.SettingsUi
import com.kongeskog.still.ui.SettingsActions
import com.kongeskog.still.ui.SettingsPage
import com.kongeskog.still.ui.DeviceRow
import com.kongeskog.still.ui.ScanQrScreen
import com.kongeskog.still.ui.DetailsScreen
import com.kongeskog.still.ui.DetailsUi
import com.kongeskog.still.ui.TimerScreen
import com.kongeskog.still.ui.RenameScreen
import com.kongeskog.still.ui.CallScreen
import com.kongeskog.still.ui.CallUi
import com.kongeskog.still.bridge.CallPhase
import com.kongeskog.still.bridge.CallRingtones
import com.kongeskog.still.ui.RingtoneOption
import com.kongeskog.still.ui.ConfirmScreen
import com.kongeskog.still.ui.NewGroupScreen
import com.kongeskog.still.ui.MemberScreen
import com.kongeskog.still.ui.SafetyNumberScreen
import com.kongeskog.still.ui.SearchScreen
import com.kongeskog.still.ui.SearchItem
import com.kongeskog.still.ui.MessageScreen
import com.kongeskog.still.ui.MessageActionsUi
import com.kongeskog.still.bridge.Settings
import com.kongeskog.still.bridge.Preview
import android.Manifest
import android.content.ClipData
import android.content.ClipboardManager
import android.content.pm.PackageManager
import android.util.Log
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.runtime.produceState
import androidx.lifecycle.lifecycleScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import com.kongeskog.still.bridge.AttachmentKind
import com.kongeskog.still.ui.AttachmentItem
import com.kongeskog.still.ui.AttachmentMedia
import com.kongeskog.still.ui.AttachmentType
import com.kongeskog.still.ui.PhotoScreen
import com.kongeskog.still.ui.RecordingUi
import java.io.File
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import com.kongeskog.still.ui.SpikeScreen
import com.kongeskog.still.ui.WelcomeScreen
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

private enum class Page { Welcome, Link, Checks }

/** Messages loaded per step of "Load earlier". */
private const val PAGE = 60
private sealed interface Nav {
    data object Threads : Nav
    data class Chat(val thread: Long) : Nav
    data class Message(val thread: Long, val message: Long) : Nav
    data class Details(val thread: Long) : Nav
    data class Timer(val thread: Long) : Nav
    data class Rename(val thread: Long) : Nav
    data class Member(val thread: Long, val member: Long, val name: String) : Nav
    data class AddMember(val thread: Long) : Nav
    data class Safety(val thread: Long) : Nav
    data object Search : Nav
    data object Archived : Nav
    data object NewGroup : Nav
    data class Photo(val path: String) : Nav
    data object Contacts : Nav
    data class Settings(val page: SettingsPage) : Nav
    data object Scan : Nav
    data class LinkConfirm(val code: String) : Nav
    data object Checks : Nav
    data object Relink : Nav
    data object MakeMain : Nav
}

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        clearOpenCache(this)
        clearOutboxCache(this)
        takeThread(intent)
        val client = SignalClient.get(this)
        AttachmentMedia.readBytes = client::readAttachmentBytes
        setContent {
            ThemeMMD {
                CompositionLocalProvider(LocalIndication provides NoIndication) {
                    var loaded by remember { mutableStateOf(false) }
                    LaunchedEffect(Unit) {
                        runCatching { client.load() }.onFailure {
                            Log.e("Still", "Could not open Still store: ${it.javaClass.simpleName}")
                        }
                        loaded = true
                    }
                    val account by client.account.collectAsState()
                    var page by remember { mutableStateOf(Page.Welcome) }

                    val current = account
                    when {
                        !loaded -> Unit // one blank white frame while the database opens
                        current != null -> Chats(client)
                        page == Page.Link -> Linking(client, onBack = { page = Page.Welcome })
                        page == Page.Checks -> Checks(onBack = { page = Page.Welcome })
                        else -> WelcomeScreen(onLink = { page = Page.Link })
                    }
                }
            }
        }
    }

    /** Set when a notification is tapped; the conversation list opens that thread once. */
    private val requestedThread = mutableStateOf<Long?>(null)
    private var resumed = false
    private val recorder by lazy { VoiceRecorder(this) }
    private val player = VoicePlayer()
    /** The conversation a picked file is for; set just before the picker opens. */
    private var attachTo: Long? = null
    private val picker = registerForActivityResult(ActivityResultContracts.GetContent()) { uri ->
        val thread = attachTo ?: return@registerForActivityResult
        if (uri == null) return@registerForActivityResult
        lifecycleScope.launch {
            val file = withContext(Dispatchers.IO) { importUri(this@MainActivity, uri) } ?: return@launch
            SignalClient.get(this@MainActivity).enqueueFile(thread, file.path, file.contentType, file.name, voiceNote = false)
        }
    }
    private val microphone = registerForActivityResult(ActivityResultContracts.RequestPermission()) { granted ->
        if (granted) recorder.start()
    }
    /** What to do once the microphone is allowed: answer, or place a call. */
    private var afterMicrophone: (() -> Unit)? = null
    private val callMicrophone = registerForActivityResult(ActivityResultContracts.RequestPermission()) { granted ->
        if (granted) afterMicrophone?.invoke()
        afterMicrophone = null
    }

    private fun withMicrophone(action: () -> Unit) {
        if (checkSelfPermission(Manifest.permission.RECORD_AUDIO) == PackageManager.PERMISSION_GRANTED) action()
        else {
            afterMicrophone = action
            callMicrophone.launch(Manifest.permission.RECORD_AUDIO)
        }
    }
    /** What to do once the camera is allowed: open the QR scanner. */
    private var afterCamera: (() -> Unit)? = null
    private val cameraPermission = registerForActivityResult(ActivityResultContracts.RequestPermission()) { granted ->
        if (granted) afterCamera?.invoke()
        afterCamera = null
    }

    private fun withCamera(action: () -> Unit) {
        if (checkSelfPermission(Manifest.permission.CAMERA) == PackageManager.PERMISSION_GRANTED) action()
        else {
            afterCamera = action
            cameraPermission.launch(Manifest.permission.CAMERA)
        }
    }
    private val resumes = mutableStateOf(0)
    private var shownThread: Long? = null

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        takeThread(intent)
    }

    private fun takeThread(intent: Intent?) {
        val id = intent?.getLongExtra(SignalClient.EXTRA_THREAD, 0L) ?: 0L
        if (id > 0) requestedThread.value = id
    }

    override fun onResume() {
        super.onResume()
        // Any external viewer opened for an ephemeral decrypted file has finished once Still resumes.
        clearOpenCache(this)
        resumed = true
        resumes.value++
        publishVisible()
    }

    override fun onPause() {
        // Nothing records or plays once Still is out of sight.
        if (recorder.since.value != null) recorder.cancel()
        player.stop()
        resumed = false
        publishVisible()
        super.onPause()
    }

    /** Tells the client what is on screen, so it does not notify about it. */
    private fun publishVisible() {
        SignalClient.get(this).visibleThread = if (resumed) shownThread ?: SignalClient.LIST_VISIBLE else null
    }

    @Composable
    private fun Chats(client: SignalClient) {
        // The connection must outlive the activity; starting here is allowed because we are in the foreground.
        LaunchedEffect(Unit) { ConnectionService.start(this@MainActivity) }
        val stack = remember { mutableStateListOf<Nav>(Nav.Threads) }
        val push = { nav: Nav -> stack.add(nav); Unit }
        val pop = { if (stack.size > 1) stack.removeAt(stack.lastIndex); Unit }
        val top = stack.last()
        val requested by requestedThread
        LaunchedEffect(requested) {
            requested?.let {
                stack.clear()
                stack.addAll(listOf(Nav.Threads, Nav.Chat(it)))
                requestedThread.value = null
            }
        }
        LaunchedEffect(top) { shownThread = (top as? Nav.Chat)?.thread; publishVisible() }
        BackHandler(enabled = stack.size > 1, onBack = pop)
        val scope = rememberCoroutineScope()
        // Device linking outlives the settings screen: a scan returns to the list, and the
        // confirmation has to be there when it does.
        var linkOutcome by remember { mutableStateOf<String?>(null) }
        var devicesVersion by remember { mutableIntStateOf(0) }
        val startLinkScan = { withCamera { push(Nav.Scan) } }
        val settings by client.settings.collectAsState()
        // Read once for the whole activity, so coming back to the list shows it at once
        // instead of an empty screen followed by a second redraw.
        val threads by remember { client.threads() }.collectAsState(emptyList())
        val archived by remember { client.archivedCount() }.collectAsState(0)
        // The message being replied to, per conversation, survives a visit to another screen.
        var reply by remember { mutableStateOf<Pair<Long, Long>?>(null) }
        var editing by remember { mutableStateOf<Pair<Long, Long>?>(null) }

        val call by client.call.collectAsState()
        // A ringing call may show over the lock screen; nothing else may.
        LaunchedEffect(call.phase != CallPhase.Idle) {
            setShowWhenLocked(call.phase != CallPhase.Idle)
            setTurnScreenOn(call.phase != CallPhase.Idle)
        }
        if (call.phase != CallPhase.Idle) {
            val status = when (call.phase) {
                CallPhase.Incoming -> getString(R.string.app_incoming_call)
                CallPhase.Calling -> getString(R.string.app_calling)
                CallPhase.Ringing -> getString(R.string.app_ringing)
                CallPhase.Connecting -> getString(R.string.app_connecting)
                else -> call.connectedAt?.let { elapsed(it) } ?: getString(R.string.app_connected)
            }
            BackHandler { }
            CallScreen(
                CallUi(call.name, status, call.phase == CallPhase.Incoming, call.muted, call.speaker),
                onAnswer = { withMicrophone(client::acceptCall) },
                onEnd = client::endCall,
                onMute = client::setCallMuted,
                onSpeaker = client::setCallSpeaker,
            )
            return
        }

        when (top) {
            Nav.Archived -> {
                val archivedThreads by remember { client.threads(archived = true) }.collectAsState(lastArchived)
                if (archivedThreads != null) lastArchived = archivedThreads
                val list = archivedThreads ?: return
                val archivedItems = remember(list) {
                    list.map { ThreadItem(it.id, it.title, it.snippet, if (it.time > 0) shortTime(it.time) else "", it.unread) }
                }
                ConversationListScreen(
                    archivedItems,
                    status = null, onOpen = { push(Nav.Chat(it)) }, onNew = {}, onSettings = {}, onBack = pop,
                )
            }
            Nav.NewGroup -> {
                val contacts by remember { client.contacts() }.collectAsState(lastContacts)
                if (contacts != null) lastContacts = contacts
                val list = contacts ?: return
                val contactItems = remember(list) { list.map { ContactItem(it.id, it.name, it.number) } }
                var busy by remember { mutableStateOf(false) }
                NewGroupScreen(contactItems, busy, onBack = pop) { name, members ->
                    busy = true
                    scope.launch {
                        val thread = try {
                            client.createGroup(name, members)
                        } catch (_: Exception) {
                            null
                        } finally {
                            busy = false
                        }
                        if (thread != null) { stack.clear(); stack.addAll(listOf(Nav.Threads, Nav.Chat(thread))) }
                    }
                }
            }
            Nav.Threads -> {
                val connection by client.connection.collectAsState()
                val history by client.history.collectAsState()
                val threadItems = remember(threads) {
                    threads.map { ThreadItem(it.id, it.title, it.snippet, if (it.time > 0) shortTime(it.time) else "", it.unread) }
                }
                ConversationListScreen(
                    archived = archived, onArchived = { push(Nav.Archived) },
                    threads = threadItems,
                    // A connection problem matters most, then a running import, then a build that is getting old.
                    status = connection.takeIf { it != "Connected" }?.let(::connectionText) ?: history ?: getString(R.string.app_update_due).takeIf { client.updateDue },
                    onOpen = { push(Nav.Chat(it)) },
                    onNew = { push(Nav.Contacts) },
                    onSettings = { push(Nav.Settings(SettingsPage.Main)) },
                    onSearch = { push(Nav.Search) },
                )
            }
            is Nav.Chat -> Conversation(
                client, top.thread, settings,
                initialThread = threads.firstOrNull { it.id == top.thread },
                replyTo = reply?.takeIf { it.first == top.thread }?.second,
                onReplyDone = { reply = null },
                editing = editing?.takeIf { it.first == top.thread }?.second,
                onEditDone = { editing = null },
                onBack = pop,
                onDetails = { push(Nav.Details(top.thread)) },
                onMessage = { push(Nav.Message(top.thread, it)) },
                onPhoto = { push(Nav.Photo(it)) },
            )
            is Nav.Photo -> PhotoScreen(top.path, onBack = pop)
            is Nav.Message -> MessagePage(
                client, top, settings, onBack = pop,
                onReply = { editing = null; reply = top.thread to top.message; pop() },
                onEdit = { reply = null; editing = top.thread to top.message; pop() },
            )
            is Nav.Details -> DetailsPage(
                client, top.thread, onBack = pop, onTimer = { push(Nav.Timer(top.thread)) }, onRename = { push(Nav.Rename(top.thread)) },
                onCleared = { stack.clear(); stack.add(Nav.Threads) },
                onMember = { id, name -> push(Nav.Member(top.thread, id, name)) },
                onSafetyNumber = { push(Nav.Safety(top.thread)) },
                onAddMember = { push(Nav.AddMember(top.thread)) },
            )
            is Nav.Member -> {
                val thread by remember(top.thread) { client.thread(top.thread) }.collectAsState(null)
                MemberScreen(
                    top.name, canRemove = thread?.canEdit == true, onBack = pop,
                    onMessage = {
                        scope.launch {
                            val chat = runCatching { client.threadWith(top.member) }.getOrNull() ?: return@launch
                            stack.clear(); stack.addAll(listOf(Nav.Threads, Nav.Chat(chat)))
                        }
                    },
                    onRemove = { client.removeMember(top.thread, top.member); pop() },
                )
            }
            is Nav.AddMember -> {
                val contacts by remember { client.contacts() }.collectAsState(lastContacts)
                if (contacts != null) lastContacts = contacts
                val list = contacts ?: return
                val contactItems = remember(list) { list.map { ContactItem(it.id, it.name, it.number) } }
                ContactsScreen(contactItems, onBack = pop, title = getString(R.string.app_add_member)) { id ->
                    client.addMember(top.thread, id)
                    pop()
                }
            }
            is Nav.Safety -> {
                val thread by remember(top.thread) { client.thread(top.thread) }.collectAsState(null)
                val digits by produceState<String?>(null, top.thread) { value = client.safetyNumber(top.thread) }
                SafetyNumberScreen(thread?.title.orEmpty(), digits, onBack = pop)
            }
            Nav.Search -> {
                var results by remember { mutableStateOf(emptyList<SearchItem>()) }
                var searchJob by remember { mutableStateOf<Job?>(null) }
                SearchScreen(
                    results, onBack = pop,
                    onQuery = { query ->
                        searchJob?.cancel()
                        searchJob = scope.launch {
                            results = runCatching {
                                client.search(query).map { SearchItem(it.messageId, it.threadId, it.title, it.body, shortTime(it.time)) }
                            }.getOrDefault(emptyList())
                        }
                    },
                    onOpen = { push(Nav.Chat(it)) },
                )
            }
            is Nav.Timer -> {
                val thread by remember(top.thread) { client.thread(top.thread) }.collectAsState(null)
                TimerScreen(thread?.expireTimer ?: 0, ::duration, onBack = pop) { seconds ->
                    client.setTimer(top.thread, seconds)
                    pop()
                }
            }
            is Nav.Rename -> {
                val thread by remember(top.thread) { client.thread(top.thread) }.collectAsState(null)
                thread?.let { current ->
                    RenameScreen(getString(R.string.app_group_name), current.title, onBack = pop) { name ->
                        client.renameGroup(top.thread, name)
                        pop()
                    }
                }
            }
            Nav.Contacts -> {
                val contacts by remember { client.contacts() }.collectAsState(lastContacts)
                if (contacts != null) lastContacts = contacts
                val list = contacts ?: return
                val contactItems = remember(list) { list.map { ContactItem(it.id, it.name, it.number) } }
                ContactsScreen(
                    contactItems,
                    onBack = pop,
                    onNewGroup = { pop(); push(Nav.NewGroup) },
                    onOpen = { id ->
                        scope.launch {
                            val thread = runCatching { client.threadWith(id) }.getOrNull() ?: return@launch
                            pop(); push(Nav.Chat(thread))
                        }
                    },
                )
            }
            is Nav.Settings -> SettingsPages(
                client, top.page, settings, onBack = pop, onOpen = { push(Nav.Settings(it)) },
                onChecks = { push(Nav.Checks) }, onRelink = { push(Nav.Relink) }, onMakeMain = { push(Nav.MakeMain) },
                onScan = startLinkScan, devicesVersion = devicesVersion, linkOutcome = linkOutcome,
            )
            Nav.MakeMain -> {
                var busy by remember { mutableStateOf(false) }
                var error by remember { mutableStateOf<String?>(null) }
                ConfirmScreen(
                    getString(R.string.app_main_device), getString(R.string.app_signal_on_this_phone_will_be_signed_), getString(R.string.app_make_still_the_main_device),
                    busy, error, onBack = pop,
                ) {
                    busy = true
                    scope.launch {
                        error = client.becomeMainDevice()
                        busy = false
                        if (error == null) restart(client)
                    }
                }
            }
            // Linking again is how history is fetched: Signal only offers the transfer to a device as it links.
            Nav.Relink -> Linking(client, relink = true, onBack = { client.cancelLinking(); pop() }, onLinked = { scope.launch { restart(client) } })
            Nav.Checks -> Checks(onBack = pop)
            Nav.Scan -> ScanQrScreen(
                onBack = pop,
                onRead = { text -> pop(); push(Nav.LinkConfirm(text)) },
                onUnavailable = {
                    android.widget.Toast.makeText(this, getString(com.kongeskog.still.ui.R.string.scan_unavailable), android.widget.Toast.LENGTH_LONG).show()
                    pop()
                },
            )
            is Nav.LinkConfirm -> {
                var busy by remember { mutableStateOf(false) }
                var error by remember { mutableStateOf<String?>(null) }
                ConfirmScreen(
                    getString(R.string.app_link_device), getString(R.string.app_link_warning), getString(R.string.app_link),
                    busy, error, onBack = pop,
                ) {
                    val code = top.code
                    busy = true
                    scope.launch {
                        val outcome = client.linkDevice(code)
                        busy = false
                        if (outcome == LinkDeviceResult.Linked) {
                            linkOutcome = getString(R.string.app_device_linked)
                            devicesVersion++
                            pop()
                        } else {
                            error = when (outcome) {
                                LinkDeviceResult.BadCode -> getString(R.string.app_not_a_link_code)
                                LinkDeviceResult.LimitReached -> getString(R.string.app_no_room_for_another_device)
                                LinkDeviceResult.NotPrimary -> getString(R.string.app_only_main_device_can_link)
                                LinkDeviceResult.NotConnected -> getString(R.string.app_not_connected)
                                is LinkDeviceResult.Failed ->
                                    if (outcome.reason.isBlank()) getString(R.string.app_linking_failed)
                                    else getString(R.string.app_linking_failed_reason, outcome.reason)
                                LinkDeviceResult.Linked -> ""
                            }
                        }
                    }
                }
            }
        }
    }

    private val lastThread = HashMap<Long, com.kongeskog.still.bridge.ThreadSummary>()
    private val lastMessages = HashMap<Long, List<com.kongeskog.still.bridge.ChatMessage>>()
    private var lastContacts: List<com.kongeskog.still.bridge.Contact>? = null
    private var lastArchived: List<com.kongeskog.still.bridge.ThreadSummary>? = null

    @Composable
    private fun Conversation(
        client: SignalClient, id: Long, settings: Settings,
        initialThread: com.kongeskog.still.bridge.ThreadSummary? = null,
        replyTo: Long?, onReplyDone: () -> Unit, editing: Long?, onEditDone: () -> Unit,
        onBack: () -> Unit, onDetails: () -> Unit, onMessage: (Long) -> Unit, onPhoto: (String) -> Unit,
    ) {
        // Start from what was last shown for this conversation: single e-ink frame on the way in,
        // on the way back from another screen, or when loading earlier messages.
        val thread by remember(id) { client.thread(id) }.collectAsState(lastThread[id] ?: initialThread)
        var limit by remember(id) { mutableStateOf(PAGE) }
        val loadedMessages by remember(id, limit) { client.messages(id, limit) }.collectAsState(lastMessages[id])
        thread?.let { lastThread[id] = it }
        loadedMessages?.let { lastMessages[id] = it }
        val typing by client.typing.collectAsState()
        val current = thread ?: return
        val messages = loadedMessages ?: return
        // Opening a conversation with unread messages, or receiving into the open one, marks it read.
        val latestId = messages.lastOrNull()?.id
        val unread = current.unread
        LaunchedEffect(id, latestId, unread) {
            if (unread > 0) runCatching { client.markRead(id) }
        }
        val label = when {
            id in typing -> getString(R.string.app_typing)
            current.expireTimer > 0 -> getString(R.string.signal_timer, duration(current.expireTimer))
            else -> "Signal"
        }
        ConversationScreen(
            title = current.title,
            label = label,
            messages = remember(messages, current.isGroup) {
                val burstWindowMs = 3 * 60_000L
                fun sameBurst(a: com.kongeskog.still.bridge.ChatMessage, b: com.kongeskog.still.bridge.ChatMessage): Boolean {
                    if (a.isEvent || b.isEvent) return false
                    if (a.outgoing != b.outgoing) return false
                    if (!a.outgoing) {
                        if (current.isGroup && (a.sender == null || a.sender != b.sender)) return false
                        if (!current.isGroup && a.sender != b.sender) return false
                    }
                    if (dayLabel(a.sentAt) != dayLabel(b.sentAt)) return false
                    val gap = b.sentAt - a.sentAt
                    return gap in 0L..burstWindowMs
                }
                val items = ArrayList<BubbleItem>(messages.size + 8)
                var day = ""
                for (i in messages.indices) {
                    val m = messages[i]
                    // A line with the date wherever the day changes.
                    val date = dayLabel(m.sentAt)
                    if (date != day) {
                        day = date
                        items += BubbleItem(-m.id, false, null, date, "", system = true)
                    }
                    if (m.isEvent) {
                        items += BubbleItem(m.id, false, null, listOfNotNull(m.sender, m.body).joinToString(": ").takeIf { m.body.startsWith("Group") } ?: m.body, "", system = true)
                        continue
                    }
                    val groupedWithPrev = i > 0 && sameBurst(messages[i - 1], m)
                    val groupedWithNext = i + 1 < messages.size && sameBurst(m, messages[i + 1])
                    val failed = m.outgoing && m.status == MessageStatus.Failed
                    val showFooter = !groupedWithNext || failed || m.edited
                    items += BubbleItem(
                        m.id, m.outgoing, m.sender, m.body,
                        footer = when {
                            failed -> getString(R.string.app_not_sent_tap_to_retry)
                            showFooter -> (if (m.edited) getString(R.string.app_edited) else "") + timeOfDay(m.sentAt) + if (m.outgoing) mark(m.status) else ""
                            else -> ""
                        },
                        failed = failed, quote = m.quote, reactions = m.reactions,
                        attachments = m.attachments.map {
                            val waiting = if (it.path == null) getString(R.string.tap_to_load) else ""
                            when (it.kind) {
                                AttachmentKind.Photo -> AttachmentItem(it.id, AttachmentType.Photo, it.path, getString(com.kongeskog.still.ui.R.string.photo) + waiting)
                                AttachmentKind.Voice -> AttachmentItem(it.id, AttachmentType.Voice, it.path, getString(com.kongeskog.still.ui.R.string.voice_note) + waiting)
                                AttachmentKind.File -> AttachmentItem(it.id, AttachmentType.File, it.path, it.name)
                            }
                        },
                        groupedWithPrev = groupedWithPrev,
                        groupedWithNext = groupedWithNext,
                    )
                }
                items
            },
            editing = editing?.let { target -> messages.firstOrNull { it.id == target } }?.body,
            onCancelEdit = onEditDone,
            onLoadEarlier = if (messages.size >= limit) { { limit += PAGE } } else null,
            playing = player.playing.value,
            onAttachment = { attachmentId ->
                val file = messages.firstNotNullOfOrNull { m -> m.attachments.firstOrNull { it.id == attachmentId } }
                val path = file?.path
                when {
                    file == null -> Unit
                    path == null -> client.download(attachmentId)
                    file.kind == AttachmentKind.Photo -> onPhoto(path)
                    file.kind == AttachmentKind.Voice -> player.toggle(lifecycleScope, attachmentId, path, client::readAttachmentBytes)
                    else -> lifecycleScope.launch {
                        val ephemeral = path.endsWith(".stla")
                        val target = if (ephemeral) {
                            withContext(Dispatchers.IO) { client.materializeAttachmentTemp(path, file.name) }
                        } else {
                            File(path)
                        }
                        if (target != null) launchFileViewer(this@MainActivity, target, file.contentType, ephemeral)
                    }
                }
            },
            onAttach = {
                attachTo = id
                runCatching { picker.launch("*/*") }
            },
            recording = recorder.since.value?.let { RecordingUi(elapsed(it)) },
            onRecord = {
                if (checkSelfPermission(Manifest.permission.RECORD_AUDIO) == PackageManager.PERMISSION_GRANTED) recorder.start()
                else microphone.launch(Manifest.permission.RECORD_AUDIO)
            },
            onRecordCancel = recorder::cancel,
            onCall = if (!current.isGroup && !current.isSelf) { { withMicrophone { ConnectionService.start(this); client.startCall(id) } } } else null,
            conversationKey = id,
            onRecordSend = {
                recorder.finish()?.let { file -> client.enqueueFile(id, file.path, "audio/aac", null, voiceNote = true) }
            },
            showSenders = current.isGroup,
            largeText = settings.largeText,
            enterSends = settings.enterSends,
            replyingTo = replyTo?.let { target -> messages.firstOrNull { it.id == target } }?.let { "${it.sender ?: "You"}: ${messagePreview(it)}" },
            onCancelReply = onReplyDone,
            onBack = onBack,
            onDetails = onDetails,
            onMessage = onMessage,
            onRetry = { messageId -> client.retry(messageId, id) },
            onTyping = { started -> client.typing(id, started) },
            onSend = { text ->
                if (editing != null) client.edit(editing, text) else client.enqueueText(id, text, replyTo)
                onReplyDone()
                onEditDone()
            },
        )
    }

    /** Minutes and seconds since [start], re-read once a second while a recording runs. */
    @Composable
    private fun elapsed(start: Long): String {
        val now by produceState(System.currentTimeMillis(), start) {
            while (true) {
                delay(1000)
                value = System.currentTimeMillis()
            }
        }
        val seconds = ((now - start) / 1000).coerceAtLeast(0)
        return "%d:%02d".format(seconds / 60, seconds % 60)
    }

    /** Inside a conversation the date lines carry the day, so each message shows only its time. */
    private fun timeOfDay(time: Long): String = android.text.format.DateFormat.getTimeFormat(this).format(Date(time))

    private fun dayLabel(time: Long): String = when {
        DateUtils.isToday(time) -> getString(R.string.app_today)
        DateUtils.isToday(time + DateUtils.DAY_IN_MILLIS) -> getString(R.string.app_yesterday)
        else -> SimpleDateFormat("EEE d MMM", Locale.getDefault()).format(Date(time))
    }

    private fun mark(status: MessageStatus) = when (status) {
        MessageStatus.Sending -> " ·"
        MessageStatus.Sent -> " ✓"
        MessageStatus.Delivered, MessageStatus.Read -> " ✓✓"
        MessageStatus.Failed -> ""
    }

    @Composable
    private fun MessagePage(client: SignalClient, nav: Nav.Message, settings: Settings, onBack: () -> Unit, onReply: () -> Unit, onEdit: () -> Unit) {
        var loaded by remember(nav.message) { mutableStateOf(false) }
        var message by remember(nav.message) { mutableStateOf<com.kongeskog.still.bridge.ChatMessage?>(null) }
        LaunchedEffect(nav.message) {
            client.message(nav.message).collect {
                message = it
                loaded = true
            }
        }
        val current = message
        // Deleted while open, or not loaded yet: nothing to act on.
        if (current == null) {
            if (loaded) LaunchedEffect(Unit) { onBack() }
            return
        }
        val status = when (current.status) {
            MessageStatus.Sending -> getString(R.string.app_sending)
            MessageStatus.Sent -> getString(R.string.app_sent)
            MessageStatus.Delivered -> getString(R.string.app_delivered)
            MessageStatus.Read -> getString(R.string.app_read)
            MessageStatus.Failed -> getString(R.string.app_not_sent)
        }
        MessageScreen(
            MessageActionsUi(
                body = messagePreview(current), sent = fullTime(current.sentAt), status = status.takeIf { current.outgoing },
                own = current.outgoing && current.status != MessageStatus.Failed,
                // Signal accepts edits for a day after sending.
                canEdit = current.outgoing && current.body.isNotEmpty() && current.attachments.isEmpty() && current.status != MessageStatus.Failed &&
                    System.currentTimeMillis() - current.sentAt < DateUtils.DAY_IN_MILLIS,
                canCopy = current.body.isNotEmpty(),
            ),
            onBack = onBack,
            onReact = { emoji -> client.react(current.id, emoji); onBack() },
            onReply = onReply,
            onEdit = onEdit,
            onCopy = {
                getSystemService(ClipboardManager::class.java).setPrimaryClip(ClipData.newPlainText(getString(R.string.app_message), current.body))
                onBack()
            },
            onDeleteForMe = { client.deleteForMe(current.id); onBack() },
            onDeleteForEveryone = { client.deleteForEveryone(current.id); onBack() },
        )
    }

    @Composable
    private fun DetailsPage(client: SignalClient, id: Long, onBack: () -> Unit, onTimer: () -> Unit, onRename: () -> Unit, onMember: (Long, String) -> Unit, onCleared: () -> Unit,
        onSafetyNumber: () -> Unit, onAddMember: () -> Unit,
    ) {
        val thread by remember(id) { client.thread(id) }.collectAsState(null)
        val settings by client.settings.collectAsState()
        var members by remember(id) { mutableStateOf(emptyList<ContactItem>()) }
        LaunchedEffect(id) { members = client.groupMembers(id).map { ContactItem(it.id, it.name, null) } }
        val current = thread ?: return
        DetailsScreen(
            DetailsUi(
                title = current.title,
                label = if (current.isGroup) getString(R.string.group_members, members.size) else "Signal",
                isGroup = current.isGroup,
                timer = duration(current.expireTimer),
                canEdit = !current.isGroup || current.canEdit,
                muted = current.muted, pinned = current.pinned, blocked = current.blocked, archived = current.archived,
                canLeave = current.isGroup && members.isNotEmpty(),
                members = members,
            ),
            onBack = onBack, onTimer = onTimer, onRename = onRename,
            onMember = { memberId -> onMember(memberId, members.firstOrNull { it.id == memberId }?.name.orEmpty()) },
            onPin = { client.setPinned(id, it) },
            onBlock = { client.setBlocked(id, it) },
            onArchive = { client.setArchived(id, it) },
            onSafetyNumber = onSafetyNumber, onAddMember = onAddMember,
            onLeave = { client.leaveGroup(id); onBack() },
            onMute = { client.setMuted(id, it) },
            onDelete = { client.clearConversation(id); onCleared() },
        )
    }

    @Composable
    private fun SettingsPages(
        client: SignalClient, page: SettingsPage, settings: Settings,
        onBack: () -> Unit, onOpen: (SettingsPage) -> Unit, onChecks: () -> Unit, onRelink: () -> Unit, onMakeMain: () -> Unit,
        onScan: () -> Unit, devicesVersion: Int, linkOutcome: String?,
    ) {
        val account by client.account.collectAsState()
        val connection by client.connection.collectAsState()
        val scope = rememberCoroutineScope()
        var devices by remember { mutableStateOf<List<DeviceRow>?>(null) }
        var deviceStatus by remember { mutableStateOf<String?>(null) }
        var deviceBusy by remember { mutableStateOf(false) }
        var devicesRefreshing by remember { mutableStateOf(false) }
        var devicesUpdatedAt by remember { mutableStateOf<String?>(null) }
        var ringtoneSel by remember { mutableStateOf(CallRingtones.current(this@MainActivity)) }
        var systemRingtones by remember { mutableStateOf<List<RingtoneOption>>(emptyList()) }
        var ringtonePreview by remember { mutableStateOf<CallRingtones.Handle?>(null) }

        fun stopRingtonePreview() {
            ringtonePreview?.stop()
            ringtonePreview = null
        }

        fun playRingtonePreview() {
            stopRingtonePreview()
            ringtonePreview = CallRingtones.play(this@MainActivity, looping = false)
        }

        DisposableEffect(page) {
            if (page != SettingsPage.Ringtone) stopRingtonePreview()
            onDispose { stopRingtonePreview() }
        }

        LaunchedEffect(page) {
            if (page == SettingsPage.Ringtone) {
                ringtoneSel = CallRingtones.current(this@MainActivity)
                if (systemRingtones.isEmpty()) {
                    systemRingtones = withContext(Dispatchers.IO) {
                        CallRingtones.systemRingtones(this@MainActivity)
                            .map { RingtoneOption(it.title, it.uri) }
                    }
                }
            }
        }

        fun refreshDevices() {
            if (devicesRefreshing) return
            scope.launch {
                devicesRefreshing = true
                try {
                    val fetched = client.linkedDevices()?.map {
                        DeviceRow(it.id, it.name, android.text.format.DateFormat.getMediumDateFormat(this@MainActivity).format(Date(it.lastSeen)))
                    }
                    devices = fetched
                    if (fetched != null) {
                        devicesUpdatedAt = timeOfDay(System.currentTimeMillis())
                    }
                } finally {
                    devicesRefreshing = false
                }
            }
        }

        LaunchedEffect(page, devicesVersion, account?.deviceId) {
            if (page == SettingsPage.Devices) {
                linkOutcome?.let { deviceStatus = it }
                refreshDevices()
            } else if (page == SettingsPage.Account && account?.deviceId == 1) {
                refreshDevices()
            }
        }

        val actions = object : SettingsActions {
            override fun readReceipts(on: Boolean) = client.update { it.copy(readReceipts = on) }
            override fun typingIndicators(on: Boolean) = client.update { it.copy(typingIndicators = on) }
            override fun notifications(on: Boolean) = client.update { it.copy(notifications = on) }
            override fun preview(choice: Int) = client.update { it.copy(preview = Preview.entries[choice]) }
            override fun ringtoneDefault() {
                CallRingtones.selectDefault(this@MainActivity)
                ringtoneSel = CallRingtones.current(this@MainActivity)
                playRingtonePreview()
            }
            override fun ringtoneSilent() {
                CallRingtones.selectSilent(this@MainActivity)
                ringtoneSel = CallRingtones.current(this@MainActivity)
                stopRingtonePreview()
            }
            override fun ringtoneSystem(uri: String, title: String) {
                CallRingtones.selectSystem(this@MainActivity, uri, title)
                ringtoneSel = CallRingtones.current(this@MainActivity)
                playRingtonePreview()
            }
            override fun enterSends(on: Boolean) = client.update { it.copy(enterSends = on) }
            override fun largeText(on: Boolean) = client.update { it.copy(largeText = on) }
            override fun checks() = onChecks()
            override fun transferHistory() = onRelink()
            override fun makeMain() = onMakeMain()
            override fun scanDevice() = onScan()
            override fun refreshDevices() = refreshDevices()
            override fun removeDevice(id: Int) {
                if (deviceBusy) return
                scope.launch {
                    deviceBusy = true
                    deviceStatus = if (client.removeLinkedDevice(id)) getString(R.string.app_device_removed) else getString(R.string.app_could_not_remove_the_device)
                    deviceBusy = false
                    refreshDevices()
                }
            }
        }
        val versionName = remember { packageManager.getPackageInfo(packageName, 0).versionName ?: "" }
        SettingsScreen(
            page,
            SettingsUi(
                number = account?.number ?: getString(R.string.app_unknown),
                device = if (account?.deviceId == 1) getString(R.string.app_main_device) else getString(R.string.linked_device_n, account?.deviceId ?: 0),
                connection = connectionText(connection),
                isMain = account?.deviceId == 1,
                updateDue = client.updateDue, librariesUpdated = client.librariesUpdated,
                devices = devices, deviceStatus = deviceStatus, deviceBusy = deviceBusy,
                devicesRefreshing = devicesRefreshing, devicesUpdatedAt = devicesUpdatedAt,
                version = versionName,
                readReceipts = settings.readReceipts, typingIndicators = settings.typingIndicators,
                notifications = settings.notifications, preview = settings.preview.ordinal,
                ringtoneLabel = when (ringtoneSel.mode) {
                    CallRingtones.MODE_SILENT -> getString(com.kongeskog.still.ui.R.string.silent)
                    CallRingtones.MODE_SYSTEM -> ringtoneSel.label ?: getString(com.kongeskog.still.ui.R.string.system_default)
                    else -> getString(com.kongeskog.still.ui.R.string.system_default)
                },
                ringtoneMode = ringtoneSel.mode,
                ringtoneUri = ringtoneSel.uri,
                systemRingtones = systemRingtones,
                enterSends = settings.enterSends, largeText = settings.largeText,
            ),
            actions, onBack, onOpen,
        )
    }

    /** The client reports connection states in English; only the screen is translated. */
    private fun connectionText(state: String): String = when (state) {
        "Connected" -> getString(R.string.app_connected)
        "Connecting…" -> getString(R.string.app_connecting)
        "Not connected" -> getString(R.string.app_not_connected)
        "Signed out by Signal. Link again." -> getString(R.string.app_signed_out)
        "Signal no longer accepts this version. Still needs updating." ->
            getString(R.string.app_signal_version_unsupported)
        else -> state
    }

    private fun messagePreview(m: com.kongeskog.still.bridge.ChatMessage): String =
        m.body.ifEmpty {
            val att = m.attachments.firstOrNull()
            when (att?.kind) {
                AttachmentKind.Photo -> getString(com.kongeskog.still.ui.R.string.photo)
                AttachmentKind.Voice -> getString(com.kongeskog.still.ui.R.string.voice_note)
                AttachmentKind.File -> att.name.ifBlank { getString(com.kongeskog.still.ui.R.string.file) }
                null -> ""
            }
        }

    private fun duration(seconds: Int): String = when {
        seconds == 0 -> getString(R.string.app_off)
        seconds % 604800 == 0 -> "${seconds / 604800} wk"
        seconds % 86400 == 0 -> "${seconds / 86400} d"
        seconds % 3600 == 0 -> "${seconds / 3600} h"
        seconds % 60 == 0 -> "${seconds / 60} min"
        else -> "$seconds s"
    }

    private fun fullTime(time: Long): String =
        SimpleDateFormat("d MMM", Locale.getDefault()).format(Date(time)) + ", " + android.text.format.DateFormat.getTimeFormat(this).format(Date(time))

    /**
     * Tears down the running connection and relaunches Still on a clean activity stack so
     * a newly linked or promoted device starts with a fresh Rust core, RingRTC manager, and service.
     */
    private suspend fun restart(client: SignalClient) {
        stopService(Intent(this, ConnectionService::class.java))
        withContext(Dispatchers.IO) { client.shutdown() }
        startActivity(Intent.makeRestartActivityTask(componentName))
    }

    /** Time of day for today, in the system's 12- or 24-hour style; otherwise day and month. */
    private fun shortTime(time: Long): String =
        if (DateUtils.isToday(time)) android.text.format.DateFormat.getTimeFormat(this).format(Date(time))
        else SimpleDateFormat("d MMM", Locale.getDefault()).format(Date(time))

    @Composable
    private fun Linking(client: SignalClient, relink: Boolean = false, onBack: () -> Unit, onLinked: (() -> Unit)? = null) {
        var armed by remember { mutableStateOf(!relink) }
        // Linking belongs to the client, not this screen, so Back does not cancel it.
        LaunchedEffect(Unit) {
            if (relink) {
                client.restartLinking()
                armed = true
            } else {
                client.startLinking()
            }
        }
        val link by client.linkState.collectAsState()
        if (armed && onLinked != null && link == LinkState.Linked) LaunchedEffect(Unit) { onLinked() }
        val state = when (val it = link) {
            null, LinkState.Connecting -> LinkUi.Connecting
            is LinkState.ShowCode -> LinkUi.Code(it.url)
            LinkState.Registering, LinkState.Linked -> if (armed) LinkUi.Registering else LinkUi.Connecting
            is LinkState.Failed -> LinkUi.Failed(it.reason)
        }
        BackHandler(onBack = onBack)
        LinkScreen(state, onBack, onRetry = { client.restartLinking() })
    }

    @Composable
    private fun Checks(onBack: () -> Unit) {
        val lines = remember { mutableStateListOf<CheckLine>() }
        var running by remember { mutableStateOf(false) }
        val scope = rememberCoroutineScope()
        BackHandler(onBack = onBack)
        SpikeScreen(lines, running, onBack) {
            lines.clear()
            running = true
            scope.launch {
                withContext(Dispatchers.IO) {
                    Spike.run(applicationContext) { step -> runOnUiThread { lines += CheckLine(step.name, step.ok, step.detail) } }
                }
                running = false
            }
        }
    }
}

/** Disables Material ripple animations globally so taps snap cleanly on e-ink in a single frame. */
private object NoIndication : IndicationNodeFactory {
    override fun create(interactionSource: InteractionSource): DelegatableNode = object : Modifier.Node() {}
    override fun hashCode(): Int = -1
    override fun equals(other: Any?): Boolean = other === this
}
