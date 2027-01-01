# Development log

## E01.1 — Ethernet reliability and network recovery

- Used Windows `GetIfEntry2` hardware and connector flags alongside the adapter interface type to distinguish cable Ethernet from virtual adapters. Included address-less adapters in snapshots so DHCP/APIPA initialization can be observed. Advertised physical cable IPv4 addresses in mDNS to distinguish peer cable endpoints from other APIPA endpoints.
- Bounded LAN connection attempts to four distinct endpoints and one TCP attempt per endpoint. Existing pre-offer fallback remains in the app; TLS identity and post-offer failures remain terminal.
- Added a debounced network monitor that recreates Zeroconf sockets and registration after interface or IPv4 changes, clearing stale discoveries and LAN route authorizations.
- Added bounded initialization polling and multi-endpoint fallback to the Ethernet debug sender. Isolated radio startup errors from an active LAN transfer.
- Added mocked regression tests for adapter classification, APIPA candidates, endpoint fallback, socket recreation, initialization and radio failure.

The prior E01 two-computer transfer was reported successful in both directions. E01.1 cable reconnect, virtual adapter and fallback scenarios remain to be checked on two Windows computers using the README steps.

On the current Windows host, an API snapshot identified `169.254.83.107` as **Tailscale** (interface index 49, type 53, virtual), `169.254.37.44` as **Ethernet** (index 21, type 6, physical, disconnected at inspection time), and the WSL and Hyper-V interfaces as virtual. This identifies the previously unknown local adapter on this host; it does not establish remote reachability or validate E01.1 transfers.

## E02 — network assistance and transport visibility

The user reports subsequent E01.1 physical tests passed for bidirectional Ethernet, cable hotplug, mDNS socket recreation, GUI route selection, and operation despite Wi-Fi Direct startup failure. The earlier Tailscale address identification is confirmed.

- Added Ethernet readiness states for cable, address assignment, discovery and TCP failure. Normal Windows DHCP/APIPA remains the preferred address setup. An assisted dialog explains missing addresses; no automatic static IP assignment was added because safe two-computer coordination and restoration are not available.
- Chose a stable Windows TCP listener port (43123, configurable by environment variable) so consented firewall rules survive normal restarts. The main app remains unprivileged. A separate UAC-approved PowerShell command creates or verifies only local, executable-bound, interface-bound, subnet-limited LocalDrop rules for UDP 5353 and the listener TCP port. A separate approved action removes only matching managed rules. Rules persist after an unexpected exit and are reconciled on the next approved setup.
- Classified both outgoing and incoming transfers after TLS setup from the actual socket address and adapter metadata. The GUI badge now shows Ethernet, Wi-Fi LAN, Wi-Fi Direct, or unknown LAN; sender and receiver progress include speed and remaining time. Transfer history records the method.
- Normal logging defaults to INFO; DEBUG is opt-in. Expected radio and connection failures have concise warnings, with tracebacks at DEBUG.
- Added mocked tests for readiness, rule scope, UAC cancellation, configuration failure, transport classification, GUI labels and existing transfer behavior. Privileged firewall operations and E02 two-computer acceptance were not executed during development.

Remaining limits: a LocalDrop rule can coexist with a broader user-created rule; LocalDrop never edits that rule. Organization policy may prevent local rules from taking effect. A cable with no Windows IPv4 address requires assisted network setup because LocalDrop cannot coordinate safe automatic static addresses. The consented rules are associated with the current Python executable path, so an interpreter-path change requires cleanup from the previous installation. Wi-Fi Direct startup failures remain transport-specific; after re-enabling Wi-Fi, restart the app to retry the radio backend.

## E02.1 — route authorization lifecycle and logging

The confirmed regression path was `MainWindow.reset_workflow()` calling
`NetworkManager.clear_links()` after a send completed or was cancelled. That
method cleared every authorization, including the peer's mDNS LAN route. The
next inbound Ethernet socket was rejected before TLS; the sender consequently
reported a TLS handshake reset. A regression test reproduced this failure
before the fix. Two additional lifecycle problems were found: network socket
recreation emits an empty discovery snapshot that immediately cleared LAN
authorizations, and unchanged discovered peers did not renew the 240-second
authorization because discovery emitted no new snapshot.

- Wi-Fi Direct cleanup now removes only Wi-Fi Direct authorizations. LAN
  discovery owns LAN authorizations; transfer completion, decline, cancellation,
  and failure leave them intact. LAN routes renew from the current discovery
  state on every five-second UI maintenance tick, including during transfers.
- Temporary empty discovery snapshots retain routes for 30 seconds. A peer
  missing beyond that grace, an expired authorization, or an explicit LAN reset
  is removed with a DEBUG reason. Discovery, local interface, session,
  transport, and expiry transitions are logged at DEBUG. Incoming sockets
  still require an authorized source and matching local interface when known;
  TLS identity checks and receiver approval are unchanged.
- Expected WinError 59 and 1231 discovery failures are summarized and rate
  limited at INFO logging level. DEBUG retains tracebacks, while unexpected
  networking errors remain unsuppressed. Radio failure warnings are emitted by
  the backend once; the UI records the event at DEBUG. Routine mDNS refreshes
  moved to DEBUG.
- Declared `winrt-Windows.Foundation` and `winrt-Windows.Storage.Streams`
  because the WinRT async and buffer projections require them. The latter
  supplies `winrt.windows.storage`; no unrelated WinRT packages were added.

Automated validation on the current Python 3.14.5 Windows host: 108 unittest
tests passed; `python -m compileall -q secure_share tests` passed. Python 3.12
is not installed on this host. No physical two-computer recheck or firewall
change was performed in this development pass.

## E02.2 — network transitions and transport topology

- The discovery monitor now observes connected adapter addresses and the
  selected default route. On a detected change it announces a transition,
  invalidates LAN authorizations tied to disappeared local addresses, and
  debounces one mDNS restart. A connected physical Ethernet adapter with no
  IPv4 is allowed up to 20 seconds for DHCP or APIPA when no other interface
  has an address. Only connected addresses are advertised on Windows.
- LAN candidates are rebuilt from current discovery before a send and after
  each pre-offer TCP failure. The route check asks the kernel for its chosen
  source address without sending a packet, requires a compatible local subnet,
  prefers a physical Ethernet route when the peer advertises one, and retains
  reachable virtual interfaces. TCP attempts remain bounded to four. A request
  with no usable route waits on the Qt event loop for up to 35 seconds and can
  be cancelled; an available Wi-Fi Direct route can be used immediately, and
  a newly discovered LAN route resumes a waiting transfer automatically. Active
  accepted transfers are not restarted.
- Established sockets now use three user-facing labels: Ethernet for a
  physical Ethernet APIPA pair or explicit application-managed direct state,
  LAN for router-based, wireless, mixed, or ambiguous LAN, and Wi-Fi Direct for
  an explicit radio session. Current code does not configure direct static
  addressing, so an ambiguous static cable connection is labeled LAN. Both
  directions classify from the established socket, and transfer history keeps
  the resulting label. Detailed route and interface evidence stays at DEBUG.
- Pre-offer TCP candidate failures are DEBUG details while recovery remains
  possible; the GUI reports a final failure after available routes are spent.
  WinRT `Storage.Streams` and `Foundation` remain declared for Windows, and
  dependency checks report the complete missing module list at startup. No
  firewall code or secure transfer protocol was changed.

Automated regression tests cover route ranking, stale endpoint rejection,
startup without connectivity, delayed IPv4, rapid network changes, waiting and
cancelled transfers, refreshed fallback, authorization preservation, and the
three labels. The current Windows Python 3.14.5 host passed 130 unittest tests,
`python -m compileall -q secure_share tests`, and `pip check` in `.venv`;
`missing_modules()` returned an empty list. Python 3.12 and two-computer
physical acceptance remain to be checked on the separate PC. No physical
transfer or firewall change was performed in this development pass.

## E02.3 — verified peer availability and persistent transfer results

- Confirmed that mDNS discovery previously populated the normal device list
  directly. A stale DHCP endpoint could therefore appear Online before the
  listener or route worked. Candidate discovery and verified LAN availability
  are now separate. A capability-advertised nonce probe uses the existing
  authorized TLS listener and public-key check, without a file offer, approval,
  or history write. The listener accepts probes independently of the active
  file receive lock and limits concurrent clients.
- Discovery increments a generation at the start of a meaningful network
  transition; changed interfaces lose verified availability immediately.
  Stale callbacks and probe results cannot restore it. Connected physical
  interfaces require a preferred, unexpired IPv4 address where Windows DAD
  metadata is available. Route and gateway changes reset the configurable
  stabilization timer. Fresh probes are bounded and cached briefly; sending
  always performs an additional route and identity preflight. An unaccepted
  send interrupted by a network change waits for recovery, while accepted
  transfers continue normally. Wi-Fi Direct scans appear as Connect candidates
  rather than online peers until a session is negotiated.
- Removed send/receive completion dialogs. The existing panel retains the last
  outcome with measured bytes, time, average speed, actual transport, progress,
  file and peer details, and integrity status. Declined, cancelled, and failed
  results remain inline. Results do not retain network workers or handles.
- Added regression coverage for mDNS-only discovery, stale generations,
  verification and identity failure, pending send recovery/cancellation,
  affected and unaffected interfaces, probe isolation from approval, fallback
  preflight, authorization, and persistent transfer presentation.

Automated validation on this Windows Python 3.14 host: 152 unittest tests
passed with `python -m unittest discover -s tests -v`, and
`python -m compileall -q secure_share tests` passed. Two-computer physical
acceptance and Python 3.12 validation remain pending on the separate PC. No
firewall configuration was changed.

## E02.4 — compact transfer panel and readiness diagnostics

The user's latest two-computer test confirmed LAN → direct Ethernet → LAN
recovery without restarting. This pass kept that discovery and authorization
behavior intact.

- Moved active progress, confirmed transport, file/peer details, live speed,
  ETA, and Cancel into the existing transfer panel. The application network
  status now sits above the device list and hides during a transfer. Removed
  the permanent approval hint and bottom status line. Waiting for approval is
  shown only during that stage.
- The same panel now presents a compact final result with a close button and
  receiver Open folder action. It keeps actual bytes and progress for failed,
  cancelled, and declined transfers. Completion has one success title and no
  visible integrity label or popup. Buttons retain fixed compact sizing;
  long names cannot force the window wider.
- Sender and receiver now measure final data-transfer duration from the same
  monotonic stream interval used for average speed. Manifest preparation,
  approval waiting, and result presentation are excluded from the displayed
  performance interval. The measured values are saved in the result object.
- Readiness verification no longer prints duplicate DEBUG tracebacks from
  both connection and probe layers. A successful preferred route stops further
  probing; failed endpoints use bounded backoff, cleared on network generation
  changes, while alternate routes remain eligible. Unchanged route ranking
  and authorization renewal logs are deduplicated without changing route
  authorization or filtering virtual interfaces by name.

Automated validation on this Windows Python 3.14 host: 157 unittest tests
passed and `python -m compileall -q secure_share tests` passed. An offscreen
PySide6 layout smoke check using the project environment verified active and
all four final states at 420 px width, including a long filename and compact
controls. Two-computer UI validation remains a manual check. No firewall or
network configuration was changed.

## E02.5 — shutdown reliability and initial availability

- Moved the transport badge into the filename header beside the compact dismiss
  button. The filename keeps its middle elision and full-text tooltip. Sender
  and receiver use the same transfer panel and status component.
- The close path previously stopped timers but did not wait for mDNS cleanup,
  readiness workers, active TCP clients or the non-daemon WinRT worker. It also
  had no explicit qasync `aboutToQuit` stop connection. Shutdown now stops new
  work, cancels pending approval waits and active sockets, waits for worker
  completion off the Qt thread, closes Zeroconf, joins the radio, closes the
  store last, and quits the event loop. Cleanup is idempotent. The exact thread
  responsible for the originally reported console hang was not captured before
  this fix; these were confirmed lifecycle defects in the old close path.
  An isolated f3da055 baseline exited at 0, 1, 2 and 5 second close delays on
  this machine. At 5 seconds, a timed thread dump showed Python waiting for the
  WinRT worker to finish; it subsequently stopped. The indefinite hang was not
  reproduced locally, so its exact triggering interleaving remains unknown.
- The three early rejected sockets with `expected sources=[]` establish that
  the receiving side had no matching mDNS route authorization at those times.
  The supplied logs cannot distinguish delayed mDNS, asymmetric discovery or
  stale advertisements. Rejected local connections now prompt a rate-limited
  fresh mDNS browse. Failed readiness probes retry within 10 seconds instead
  of backing off to 30 seconds. Authorization, TLS identity checks and verified
  online status remain mandatory. DEBUG logs include discovery snapshots and
  probe retry timing for the next two-computer run.
- Local offscreen Windows process tests passed for immediate close, close after
  startup, three consecutive launches, an active readiness probe, an attempted
  send, a concurrent discovery refresh, an unavailable radio, and simulated
  no-network adapter state. Each process returned to the console and TCP port
  43123 could be bound immediately afterward. The send case was cancelled
  before an offer; completed and midstream two-computer transfers remain untested.
  Staggered startup and the actual 73-second availability cause still need a
  two-computer test. Unit suite: 158 tests passed. Syntax compile: passed.

## E02.6 ? compact interface

Reduced header and file area sizes, restored visible device identity, compacted device rows, grouped offline trusted devices behind a disclosure, shortened transport labels, and moved the folder action to the statistics row. Transfer panel height now follows its content. The existing 158 unit tests and compileall pass; an offscreen Windows startup and shutdown smoke test passed. Full visual review across transfer states and Windows scaling levels remains outstanding. Drag-over feedback, responsive folder action placement, and centralized styling remain incomplete.

Follow-up corrections keep offline devices visible below an Offline divider,
use existing bundled SVG icons, and reserve bottom status space while keeping
the header readiness indicator in place.

Confirmed and fixed the transient window regression: DeviceRow called
setVisible(True) on a parentless connection-detail QLabel before attaching its
nested layout. A real Qt Show-event trace reproduced a standalone label window
on every row creation. Parenting the label to its row before setting visibility
eliminates those windows. The earlier tooltip explanation was not the root cause.
A regression test monitors real Qt window Show events across repeated online,
candidate and offline row creation. All 161 tests and compileall passed.

## Unified transfer status panel

Kept the transfer panel visible in idle, active and retained-result states. Added in-memory sent and received totals keyed by direction and the existing transfer ID, propagated through internal completion records. Added the default Downloads action and an inline dismissible network, discovery, radio and keychain warning area. Existing automatic and approved receive paths and the completed transfer destination action remain unchanged. Automated validation: 164 tests and compileall passed; an offscreen Windows smoke test exercised idle display, duplicate accounting, result dismissal and notification dismissal. Two-computer transfer and Windows display scaling validation remain manual.

## E02.7 — Transfer lifecycle and native folders

- The transfer card keeps the selection, peer context and transport at the top,
  followed by measured progress and statistics. Activity and retained results
  share the bottom row with the contextual actions. Application notifications
  sit below it. Network phases drive preparation, connection, approval,
  streaming and verification. Transfer IDs scope progress and results to the
  current transfer, and incoming Wi-Fi Direct invitations have their own
  request IDs. Session totals still count successfully completed bytes once
  per direction and transfer ID.
- Select files, Select folder and mixed drag-and-drop share a background
  scanner. Each selected folder is one removable row with its recursive file
  count and byte total. Duplicate roots and selections already covered by a
  parent are combined. Sending scans the selected sources again. Source files
  are checked against their scanned identity, size and modification time, and
  their streamed content must match the prepared checksum.
- Ordinary file offers stay on protocol version 1. Folder offers use signed
  version 2 with a `directories` array of explicit relative directory paths and
  a `files` array whose `name` field carries the relative file path. Both use
  slash separators in the manifest. Only files have stream indexes and data
  frames. Empty directories are described by the signed manifest. LAN
  advertisements include `folder_manifest_v2`. For folder offers on every
  transport, the sender also requires a matching capability acknowledgement
  over the pinned TLS connection before sending any manifest or data. A legacy
  receiver gets the unchanged version 1 flow for files and a clear
  compatibility error on the new sender if a folder is selected.
- The receiver validates the complete manifest before creating destinations.
  The limits are 100 files for version 1 and 4,096 combined entries, 32 path
  components and 768 UTF-16 units per relative path for version 2. A path
  component may use at most 240 UTF-16 units. The existing 1 MiB control-frame
  limit and signed 63-bit byte limit apply. Unsafe Windows names, traversal,
  case conflicts and missing directory parents are rejected. A folder transfer
  creates a new `Received files` container under the approved location, with a
  numeric suffix if needed. Paths inside it retain their original root names.
  Flat transfers still receive individual collision suffixes.
- Windows walks and enumerates the tree through open directory handles,
  rejects reparse points and publishes each checked partial file with a
  same-directory rename that refuses to replace an existing name. Cancellation
  removes the current partial file and empty directories created for the
  interrupted folder transfer. Files already verified remain in place.
  [Microsoft documentation for handle-relative opens](https://learn.microsoft.com/en-us/windows/win32/api/winternl/nf-winternl-ntcreatefile)
  [Microsoft documentation for same-directory rename](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/ns-ntifs-_file_rename_information)

On Windows with Python 3.14, `python -m unittest discover -s tests -v` passed
all 182 tests and `python -m compileall -q secure_share tests` passed. The test
run used a workspace-local temporary directory for sandbox access. Coverage
includes sender and receiver processing over socket-pair frames, actual
Windows symlinks and junctions, cancellation and partial cleanup, stale UI
callbacks, legacy offers, and an offscreen Qt picker and panel check.

Manual validation remains for two Windows 11 computers over Wi-Fi Direct,
Ethernet and LAN, including an older client paired with the updated client.
Check Explorer mixed drag-and-drop, the native picker, receiver approval and
cancellation, the opened destination folder and Windows display scaling.
Python 3.12 and redirected or non-NTFS Downloads locations also need a pass.

### Mixed selection and transfer status follow-up

Click, Enter or Space on the drop area now opens File Explorer. Select files
and folders together there and drag them into the app, or copy them and press
Ctrl+V in the app. Both actions share the existing staging list and background
scanner. The receiver keeps the activity on Transferring across file boundaries and shows
Verifying at the final file's integrity check. Each file still passes its own
checksum before publication. Live statistics keep their row when speed or ETA
is temporarily unavailable.

All 182 unit tests and compileall passed. The offscreen Qt check covers
click and keyboard activation of the folder launch, mixed clipboard paths,
and stable status placement.

### Device context menu during discovery refresh

Discovery can rebuild the nearby device list while Qt is running a context
menu. The menu now releases the list item before opening and uses the saved
device ID to look up current trust when an action is chosen. Rename and Revoke
trust still work for saved offline devices. Both actions recheck trust and
identity after their dialogs return.

An offscreen Qt regression check rebuilds real list items during a nested
event loop and covers selection, dismissal, disappearance and blocking.
All 184 unit tests and compileall passed.

### Choose a destination for incoming transfers

Manual approval starts at the existing Downloads location and offers a folder
picker for the current transfer. Cancelling Browse keeps the current path.
Accept checks the directory in a worker using the receiver's guarded path and
temporary-file operations, and reports unavailable paths, insufficient space,
or write failures in the dialog. The receiver still checks the destination at
write time. Auto-accepted transfers keep their existing per-device destination.
The completed transfer opens the location reported by the receiver, including
the created container for a folder transfer.

Regression coverage exercises a missing destination, retrying with a different
folder, picker cancellation, insufficient space, denied writes, unsafe links,
and the completed transfer's folder action. All 186 tests and compileall passed.
