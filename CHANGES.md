## unreleased

* The image's .bss is cleared by Xen's loader. solo5 before 0.13.1 links it into a segment without
  flags, which that loader skips: static variables started with whatever the memory held, and Solo5
  could hang before its first message. make unikernel corrects the switch's linker script and fails
  if the finished image still has such a segment (scripts/loader-clears-bss.sh).
* --client-gso=true (EXPERIMENTAL, off by default, not yet run on Xen; see the README): take
  aggregated (GSO) TCP frames of up to 64 KB from client qubes, and forward each by one
  decision of the rules and NAT. It goes on in one piece, with the sender's segment size, to a
  netvm that takes such frames (Linux's netback, qubes-mirage-net with its --client-gso) once
  the NAT table knows its flow, and to another client that takes them; otherwise in segments
  of that size, or less on a narrower link, each with its own checksums, IP id and sequence
  number, as Linux would cut it. A segment size below 536 is never left to a peer to cut, and
  below 48, or on a frame TCP would not aggregate (SYN, RST, URG, a fragment, not TCP) or with
  a wrong checksum, the frame is dropped. Without the option nothing changes.
* The Salt file installs the release named in it, and only if the image has the sha256 written
  beside it, compared in dom0. It took the name of the latest release from a disposable qube
  into commands dom0 runs as root, and checked the image only in the qube that downloaded it. An
  image that is there under that release's name with another hash is replaced.
  test/salt/run.py tests it.
* Library patches are carried in patches/ and applied to the fetched sources by
  scripts/patch-libs.sh (make unikernel runs it), exactly (no fuzz). A patched library is known by
  the hashes of the patches and of the files they changed, checked before every build: one that
  was changed or put back since is refused, not built without its patches (it was, if its stamp
  file was still there); test/patch-libs/run.sh tests it. test/unit/run.sh runs the
  packet path's unit tests against a configured build tree.
* Rings: count the shared indices modulo 2^32 (a ring stopped, looping, after 2^32 slots),
  notify the peer only when something was pushed (each wake-up sent the netvm or the client a
  notification for nothing, and woke it), and arm a backend's req_event only when it is about
  to wait for receive requests (every refill by the client woke the firewall). The uplink's
  refill also notifies a netvm that took the new requests and re-armed before we looked (a
  mirage netvm's writer waiting for them was never woken). A client that breaks the ring
  protocol has its device closed and torn down instead of looping, and the vif is served again
  once its frontend has reset; failed sends to a link are logged at most once a minute.
* NAT table: a connection is one record in two hash tables, one for each direction, instead
  of two entries in mirage-nat's functional priority search queue, whose lookup compared
  tuples with Stdlib.compare and whose promote copied a path of the tree for every packet.
  Each key field is hashed apart from a secret seed drawn at boot, so that a client cannot put
  its flows into one bucket. Traffic in either direction keeps the connection. The two entries
  aged apart: with the one for the answers evicted, the connection's port was given to other
  connections to the same server, whose client then got the answers.
* NAT table: a full table evicts the oldest connection of the client that has the most. It was
  the oldest of all, so a client that opened connections fast enough ended all the others'.
  The limits are the same (--nat-table-size, two entries for each connection).
* NAT: new rules for a client end its connections in both directions; what came from outside
  still reached it, for as long as something came. A client's connections are also removed
  when its last vif has gone, and when a new one is connected; the next client with its address
  could get their answers. A packet that waits for the address of a rule's dsthost while the
  rules change is dropped; it opened a connection that the new rules were never asked about.
  So is one that waits when its vif goes and the client has another vif with that address, as an
  HVM can: it was asked about by the rules as they had been when the first vif went.
* NAT: the ports are drawn from a random seed of each boot. They were the same ones in the same
  order after every start of the firewall.
* The firewall's own DNS queries (for rules with a dsthost): the port of a query is never one
  on which the same resolver answers a client, and only what comes from the resolver, from
  port 53, is taken for the answer. Everything sent to that port was, so a client's UDP
  connection that had the same port got nothing while the query was out.
* DNS queries of the firewall's own, again: one that is given up because the client whose packet
  waits for it goes away gives its port and its entry back. Both stayed for ever. An answer
  counts for the query whose port it comes to, not for any query with its id: two queries with
  the same id disturbed each other, and the first ended with the answer to the second.
* NAT: a frame with a TTL of 0, of a connection that has its entry, is dropped. It was taken
  for a new connection's first: the rules were asked, and the connection was given another
  port, drawn until it was one in use for the same server, the answers to which then went to
  the client that had sent the frame. A client could take other clients' connections over in
  this way. An entry is now added only for a flow that has none.
* NAT: a client's ICMP error (unreachable, fragmentation needed, time exceeded and the like)
  is translated only if the packet it quotes was sent to that client, and by whom the error
  goes to. It was translated by whatever connection the quoted packet named, without the rules
  being asked: a client could send another one, or the Internet, data on the other's
  connections, with rules that allow it nothing. The error leaves with the firewall's address
  (it left with the client's own). A client's packets match only its own connections, and the
  uplink's only answers to them; a client whose address is that of another client's server is
  not taken for it any more. When a client comes up, the connections that others have opened to
  its address before are removed, so that their next packets reach it as those between clients
  do, and its answers them.
* Forward an established TCP flow's segments without parsing them into packet records and
  marshalling them back: rewritten in place, byte for byte what the slow path sent (TOS/ECN,
  CWR/ECE and the urgent pointer still cleared); anything
  unusual still takes the slow path, which also drops what it cannot parse (an MSS below 88).
* The fast path no longer sums a segment's payload for its TCP checksum. A full checksum is
  updated for the words the rewrite changes (RFC 1624), which gives what a recomputation gave
  when it was right and keeps the error when it was wrong (the receiver drops the segment, as
  behind a Linux router; the slow path still repairs it). A checksum the sender left blank
  (csum_blank: a Linux netfront's own TCP segments, a Linux netvm's GRO frames) has its
  pseudo-header sum updated for the new addresses and goes on flagged blank to a peer that
  takes that (one that writes feature-ipv6-csum-offload and not feature-no-csum-offload, as
  Linux's netfront and netback do); for any other peer, a mirage-net-xen one among them, it is
  completed once. data_validated is passed on as the sender said it (an aggregated frame goes
  to a client with it in any case, see below). A packet with a wrong IPv4 header checksum is
  left to the slow path. mirage-net-xen gives a listener each frame's checksum flags and takes
  them on write (patches/mirage-net-xen/09).
* Grant copies in batches, one GNTTABOP_copy hypercall for many, as Linux's netback makes
  them (mirage-xen's Import.Batch, patches/mirage-xen/01; patches/mirage-net-xen/10): the
  frames a drain of the uplink writes to clients wait in a batch, each from a page of its own
  (16 at most), until the drain ends or is about to wait; the pages of a large frame go together; and a
  client's frames are copied in a chunk before they are handed up. A response for a copy still
  to run is written at once and corrected to an error if the copy fails, before anything is
  pushed, so exactly the frames whose copies failed are refused, as before (a client's frame
  whose copy failed left the rest of its fragments unanswered). A client packet of more than
  64 fragments (Linux sends at most 18) is refused. The [net] line counts the hypercalls.
* A frame from the netvm that came in one page is handed to the firewall in that page, not
  in a copy (patches/mirage-net-xen/12): the netvm's access to the page has ended first, and
  the page is zeroed and offered again only once the frame is done with. The fast path
  rewrites it there; the slow path, whose reassembly cache keeps fragments, still gets a copy.
  The copy batch keeps its bookkeeping in arrays, so a forwarded frame allocates about a
  quarter less.
* The uplink's frontend read a receive response's status as unsigned, so an error
  (NETIF_RSP_ERROR) was a 65535-byte fragment whose copy raised; that, or any fragment running
  past its page, left the fragment's page and grant, and those of the rest of the frame, out of
  the ring for good. Such a frame is now dropped and every page goes back (patch 11).
* An aggregated frame that is dropped gives back its descriptor's slot too: the page behind it
  on the uplink's receive ring, where some 250 frames with an error response or a piece past its
  page stopped the uplink, and a client's transmit slot, once clients may send such frames
  (patch 17). Nothing is allocated any more for the descriptors of a frame that has none
  (patch 20).
* The netback can take aggregated (GSO) TCP frames from a client, up to 65,535 bytes in one
  frame, when its caller asks for them (make_backend ~accept_gso, with --client-gso): it then
  writes feature-gso-tcpv4 = 1 and holds the client's transmit ring to what Linux's netback
  takes (19 requests a frame, no piece past its page, a TCP over IPv4 descriptor with a
  segment size), dropping a frame that is not so and answering its every slot, where Linux
  disables the device for some of them (patch 18).
* The uplink's frontend can send such frames, up to 65,535 bytes, to a netvm that wrote
  feature-gso-tcpv4 = 1, laid out as Linux's netfront lays them out, when it is asked to
  (connect ~send_gso, write_gso, with --client-gso): from 128 pages of its own, waiting for
  them and for its slots before the first is written (a page there was no memory for is asked
  for again by the next frame that needs it: patch 23). One the netvm answers with an error is
  lost and counted. A frontend connected so also takes the netvm's answers while a callback
  of its listen loop waits (what the firewall sends the netvm from there, an ARP reply say, had
  to wait for answers that only the loop would have taken, once its transmit ring was full),
  and disconnecting it releases whoever waits to send, that callback too (patches 19 and 21,
  shared-memory-ring/04).
* The uplink's frontend takes back all it shared with a netvm when that is replaced (patch 24).
  The 256 pages it receives in and its two rings had stayed shared: 1 MB, and 258 of the 2,040
  grants there are, for each netvm, so that the seventh new one never got its device. Whoever
  waits for room in the old uplink's ring is let go without --client-gso too (the client whose
  frame that was could send nothing any more), and a write on it gives an error, where it
  raised an exception that ARP's timer, for one, let through.
* The uplink's listen loop does not wait for itself without --client-gso either (patch 26).
  What the firewall sends the netvm from that loop, such as the answer to an ARP request, waits
  for room like any other frame once the clients' have filled the uplink's transmit ring, and
  only the loop took the netvm's answers, which make that room: from then on no frame from the
  netvm reached any client, and none of theirs the netvm, until that was replaced or the
  firewall restarted.
* A frame from the netvm for a client that has left is dropped. It went back to the netvm, sent
  from the uplink's listen loop as well: it could stop that loop in the same way, or for up to
  9 s if the netvm was a new one whose address was not known yet.
* What a client has sent is answered before the firewall waits with one of its frames, because
  the netvm has no room for it at the time, say, and not only after that (patch 27).
* A client's ARP request does not hold up the firewall. The reply needs one of that client's
  receive requests, and until it was out the firewall took nothing more from the client. One
  that is a unikernel may post such a request only once the firewall has taken what it sends:
  then neither went on, and with the next frame from the netvm for that client nobody else got
  anything either. The reply waits in the queue of the next entry now, like any other frame,
  and is dropped like one when that queue is full; the client asks again.
* The firewall does not wait for a client to take its frames (patch 30). What a client has
  posted no receive requests for waits in a queue of its own, up to 1 MB of it and 4 MB for
  all clients together; what goes beyond that is dropped. Linux's netback has such a queue
  too, of 512 KB. The uplink's listen loop had waited instead: a client that took nothing, a
  paused qube say, stopped everybody's downloads as soon as the netvm had some 250 frames for
  it, or 16 of 64 KB, and a slow one held them all to its own pace. Two clients on MirageOS'
  own stack with TCP both ways between them stopped each other for good, and then everybody
  else.
* Clients that stand still leave the others room in that memory (patch 44). Five of them could
  fill the 4 MB and keep them for as long as they were paused, and a client that needed a moment
  for its frames then lost them. Each client can now have 136 KB, whatever the others hold, and
  when one needs more, those that have taken nothing for 5 s lose what waits for them, the one
  that has stood longest first, and only if that makes the room. Until it takes a frame again
  such a client gets no more than the 136 KB. All of them lose it when memory is short: no frame
  is taken in then, so none could have asked for the room.
* A vif that waits for an address does not take it any more once it has gone itself. When the
  one that had the address went in the same turn, as when a qube is killed, the wait was over
  already and could not be cancelled: the address stayed with a vif that was gone, and the qube,
  started again, got no answers until the firewall was restarted.
* A client goes on with the next netvm if one of its frames was waiting for the address of the
  last one, which was replaced before it had said it. That client could send nothing any more.
* A netvm that breaks the ring protocol has its device closed, as before, but a client whose
  frame waited for room there goes on at once, not only with the next netvm (patch 28).
* Nobody comes to wait any more at a ring that was shut down (shared-memory-ring/05). A client's
  frame that waited for something else when its uplink went, the pages of an aggregated frame
  or a free grant, came to the ring after that and waited there for good: the client could send
  nothing any more, and a page stayed shared with the netvm that had left.
* An uplink that does not stop by itself, as after its netvm broke the ring protocol, is taken
  down like any other when it is replaced: ARP's timer went on for good.
* After a restart of the netvm the firewall waits until the new one has written what it can do.
  It could connect just before that and take it for a netvm that can do nothing: with
  --client-gso no aggregated frames went to that netvm any more, and the firewall computed the
  checksums that were left to the netvm.
* A client can no longer fill the firewall's memory by writing its own frontend's state
  (patches/ocaml-xenstore/01). The firewall watches that key for as long as the client is there,
  and every write left 232 bytes behind for good.
* A client that breaks the ring protocol again as soon as it is served was served again ten
  times a second, and each time left a watch in xenstore behind. Its vif is now served again
  after 1 s, then 2 s, 4 s and so on up to a minute; after a minute without a break it starts at
  1 s again. A client that closes its device and comes back is served at once, as before, but
  only five times in a row: one that goes on like that, a minute after connecting at the latest,
  waits in the same way.
* A frame that the netvm answers with an error is lost, as on a wire, and the log says so of the
  first, the tenth, the hundredth and so on (patch 32). It ended the firewall, whether the netvm
  was short of memory or wrote a status there is not. An exception that nobody was there to
  catch ended the firewall too: it is logged now, the same one at most once a minute, and only
  what met it ends. Without QubesDB, or without memory, the firewall still ends.
* A netvm that goes away while the firewall connects to it for the first time is waited for, as
  one that goes away later is, however long it takes, and the next one's device may have another
  id. The firewall ended when the netvm's domain died in those moments and had to be started by
  hand, and when only the device was taken away it waited for ever for one that was gone (patch
  33). It says "still no uplink" after 10 s and then once an hour. A try that fails gives back
  its rings and its event channel. A device taken away in the last moment of connecting is
  noticed too: the uplink was then not watched any more, and stayed dead.
* A device that is replaced by another one with the same id while the firewall connects to it,
  as when the netvm restarts just then, is told from the new one (patch 38). What the firewall
  writes for its backend goes to xenstore in one piece, and only while the device still has that
  backend. It could go to the new one, which then left the state the firewall waits for, or the
  good connection to the new one was taken down as if it were the old one's: either way there
  was no uplink until the netvm was restarted once more. A transaction with xenstore in which a
  write is refused is ended now; it stayed open, and a domain may have ten. So is any other
  whose body fails, one of ocaml-vchan's say (ocaml-xenstore/02).
* xenstored may refuse a request of the firewall's while it connects to its netvm. A refused read of
  a device was taken for "this is not ours", and nobody looked again until something changed in
  xenstore. An attempt that failed after the firewall had written that it is connected left the
  netvm's side connected to rings that were gone: every later attempt waited for a netvm that was
  waiting for nothing. There was no uplink in either case until the netvm or the firewall was
  started again. The device is now closed and started anew before the next attempt, as when a
  driver is loaded again. The same for the watch on the uplink: a read that was refused as the netvm
  closed our device was logged and forgotten, and the dead uplink kept.
* qrexec: commands are taken only from dom0 (patches/mirage-qubes/02). For a call that dom0 let
  another qube make, the firewall mapped the pages that qube shared and read its messages before
  it looked at the command, which it does not know anyway. A ring order above 20 in a vchan's
  shared page is refused (patches/ocaml-vchan/01; one of 40 asked for 2 GB), a message longer
  than its protocol has ends its vchan, and a vchan's end that is closed is not touched any more
  (patches/ocaml-vchan/02).
* A piece the netvm says begins past its page is an error like any other: the frame is dropped and
  its pages go back. The piece was skipped, the frame handed up without it, and its page lost to
  the uplink for good; after 256 of them nothing more was received. A frame longer than 65,549
  bytes is dropped before a buffer is allocated for it (up to 8 MB). Frames and answers of no
  use from the netvm are counted for each uplink, and the log tells of the first, the tenth, the
  hundredth and so on (patch 37); it had a line for each one.
* Timers: a sleep started while the main loop always has something to do ends in time, not at the
  first moment of rest (ARP's retries, DNS timeouts, the waits of a change of netvm), and a
  timeout that is cancelled is dropped soon, not at its deadline.
* Grants: taking a page back that the netvm begins to use at that very moment is tried again
  later. The firewall stood still until the netvm was done with the page.
* A client's transmit request that begins past its page's end is answered with an error, and so
  is the rest of its frame. It got no answer, and the client never had the slot back; the frame
  it was part of went on without that piece. What a client writes into its slots is no longer
  worth a log line each time: the first, the tenth, the hundredth frame dropped for it and so on.
* The toolstack can take a vif away whatever its client does (patches 36 and 39): one whose
  device is closed or was never started, one that has broken its ring and waits to be served
  again, one that does not close its device when it is asked to (it has five seconds for that),
  one that writes nonsense into its keys or removes them. The firewall looked at the vif's online
  key only after the client had done something, or not at all, so libxl gave up after 10 s, and a
  client could be connected later whose vif was on its way out.
* A client that cannot be served, for what it has written or because xenstored refuses something,
  is tried again after 1 s, 2 s, 4 s and so on up to a minute. It ended the firewall. A vif that
  dom0 makes again before the firewall has seen the end of the last one is served like any other,
  and so is a client whose device starts anew without having closed: neither had a network until
  the qube was restarted.
* A request that xenstored refuses at the end of a client's connection no longer costs the
  client its network. The vif was served again, but a driver that waits for each of the
  firewall's answers, as Windows' does, waited for one it had not got, and the firewall for
  the driver. And when dom0 takes a vif away and xenstored refuses one of the last steps, the
  firewall tries again, up to five times, a second apart; the vif's directory stayed, and the
  toolstack's removal failed.
* A client's frame for which there is no page to copy it into is lost alone. It ended the
  client's listener.
* A TCP segment or UDP datagram whose checksum the firewall has made goes out flagged
  data_validated. Without a flag the receiver, Windows' driver above all, summed it once more.
* An HVM's second vif, its stub domain's or its own, that waits for the address no longer ends the
  connections of the one that has it. They end when the next vif gets the address.
* Of an HVM's two vifs, the one that waits for the address gets it as soon as nothing passes over
  the other any more (patch 43), not only when that client has finished its close. One that said
  Closing and stopped there kept the address for good.
* A client that stays connected when the firewall's end closes, as Windows' driver does, goes on
  with the rings it has: the firewall begins where it stopped (shared-memory-ring/06), as Linux's
  netback does. It began at 0, took answered requests for new ones or the ring for a broken one,
  and the client was without a network until its driver was started again. One that broke its ring
  itself is still served again only once it has reset. Linux' netfront closes too and does not
  start anew by itself: after a close that the firewall began, such a client has a network again
  only when dom0 makes its vif again (the qube restarted, or its netvm set anew).
* Netback: write a frame that fits one page, when the client has posted a receive request for
  it, without going through Lwt (the mutex, the fragment list, the joins).
* Netback: a client that goes away with its receive ring full now lets go of whoever waits for
  room in it (patch 22). Nothing woke that writer any more, and a writer was a listen loop:
  with the uplink's, no frame from the netvm reached any client, with another client's none of
  that client's got through, until a new vif was given the old one's event channel port.
* An aggregated (GSO) frame goes to a client flagged data_validated, whatever its sender said
  of its checksum and also when the firewall computed that itself, as Linux's netback flags
  every one (patch 25). Windows' driver cuts such a frame into segments, each with the TCP
  checksum of the whole, and makes that anew only if the flag is there: without it a Windows
  client dropped every segment as damaged, and a download crept along by single segments sent
  again. Linux's netfront takes such a frame either way.
* An aggregated (GSO) TCP packet from the netvm for a client that does not take GSO frames is
  cut into segments for it; it was dropped with a warning for each one, and a header-only
  frame went to the client in its place. One without don't-fragment left in IP fragments, up
  to 45 of them, where a client on MirageOS' stack stores 16; it is cut into segments too.
  Other packets too big for don't-fragment are still dropped, with the warning limited to one
  a minute. An MTU a client sets outside 576..65535 is taken as 1500, and nothing is cut for a
  link below 576 bytes.
* UDP and ICMP packets longer than a client's link leave in IP fragments again. They went whole
  to a client that takes GSO frames, which Linux's netfront accepts and Windows' driver drops: a
  UDP datagram or a ping with more than 1,476 bytes of data never reached a Windows client. And
  the first fragment carries a multiple of 8 bytes, whatever the link's MTU and the IP options
  (patches/mirage-nat/01): with a remainder in it no one could put the packet together.
* Fragments that wait for the rest of their packet are bounded, by number, size and time
  (fragment_cache.ml): 64 packets and 256 KB for a client and as much for the uplink, 1 MB for
  all of them together, 10 seconds for a packet whether another fragment comes or not. A
  fragment counts with what it takes to keep it, and is copied out of its frame. Over a limit
  the oldest packet of that neighbour goes, or of the one that holds the most, never another's.
  Fragments without payload are dropped, and so are, before anything of them is kept, those
  from an address that is not the sender's. When memory is short all of it is let go. Before,
  only the bytes of payload were counted, and one client could fill the firewall's memory.
* test/unit/gro_replay.ml: the receive slots a mirage netvm (qubes-mirage-net's software GRO
  and netback) writes, recorded in test/unit/data/corenet-gro.cap, written into the uplink's
  real netfront slot for slot and followed through the fast and slow paths and the netback to
  a client played as Linux's xen-netfront reads its ring, with GSO and without, with all its
  receive requests posted and with few: every frame checked against the netvm's with checksums
  recomputed independently, the descriptor's size, the flags, each connection's bytes, the
  slot limits xen-netfront applies, the uplink's pages. With -out it writes the client's
  receive slots for qubes-mirage-tor's netfront test; with -bench, the cost per MB of a case.
* test/unit/upload_replay.ml: the other direction, with --client-gso. Two clients, one with
  the frames of a Linux netfront and with the transmit slots qubes-mirage-tor's netfront wrote
  for its own TCP/IP stack (recorded in test/unit/data/core-tor-tx.cap), send through the
  firewall's netback, rules, NAT, fast and slow paths and netfront to a netvm that reads its
  ring as Linux's xen-netback does, and to each other: every frame compared with what it is to
  become, cut or whole, byte for byte; the drops; each limit and one over it; a netvm that
  stops, or goes away and is replaced. With -out it writes a set of the uplink's transmit
  slots for qubes-mirage-net's tests of its netback and of what its NIC sends; with -bench,
  the cost per MB of upload.
* test/unit/neighbours_test.ml: the same neighbours stop answering or taking frames, and go
  away or are replaced while the firewall waits for them. After that every frame has to pass
  at once, both ways, with nothing sent after it to push it on, and no page may still be
  shared with a netvm that has left, nor may a timer of its uplink go on. And one client that
  takes nothing, or takes its frames late, may not hold up another. In this test and the ones
  before and after it, what is on a ring when the firewall sends an event also has to end
  where a frame does, and the netvm sends one only where the ring asks for it, as Linux's
  netback does.
* test/unit/windows_test.ml: a client that receives as Windows' network driver does (xenvif's
  receiver.c, transcribed in test/unit/windows_rx.ml), with six settings of its adapter, with
  links of other lengths, and with and without the features its frontend announces. Downloads
  from a Linux netvm, in single segments and in frames of up to 64 KB, by the fast path and by
  the slow one, whatever the netvm says of the checksums, with small segments, without
  don't-fragment, and also when the client is slow to post its requests or Xen refuses the
  copy of a page; with --client-gso another client's aggregated frames; and UDP datagrams and
  pings of up to 20,000 bytes, both ways: every byte has to come through the driver. Once its
  neighbours have left, the firewall may have nothing granted to them any more.
* test/unit/waiting_test.ml: the frames that wait for one client: how much is kept, to the
  byte, how many requests a frame takes, the order, the flags and the segment size of a frame
  that waited, what is counted and logged, and what is left after the client broke its ring,
  a frame could not be sent or the device was closed.
* test/unit/two_vifs_test.ml: an HVM's two vifs with one address: which has it, who is served,
  and what is left when dom0 takes them away, with a client that does not finish its close too.
* test/unit/stands_still_test.ml: up to twelve clients that take nothing, what is left for the
  next one, when they lose what they hold, and what they get when they come back.
* test/unit/fragments_test.ml: packets in fragments through the firewall, in any order, and up to
  eight clients that send fragments and never the rest: the memory in use, and that another
  client's packets and the netvm's get through meanwhile.
* A packet a firewall rule drops no longer has its reason formatted (Format.asprintf of the
  rule) unless the debug log shows it.
* Below 20% of the heap free, the per-packet memory check ran a full collection for every
  packet. It now runs one at most every 10 ms, and every 100 ms while they do not free enough;
  a packet that comes in between is dropped.
* A firewall that had been short of memory once could go on dropping every packet after the
  shortage was over, until it was restarted, or run out of memory altogether. What a collection
  frees stays with OCaml, and the check only counts what OCaml has given back: where a
  collection does not free enough a compaction now follows, at most one a second. And OCaml's
  automatic collector works on right after a forced collection. It used to rest until the
  firewall had allocated several times the size of its heap.
* While memory is short a frame no longer gets a buffer. The check came after the frame had
  been copied, and not at all for ARP, IPv6 and frames with a wrong source: up to 64 KB for
  every frame, given back only by the next collection, so that a client that went on sending
  could use up what was left. Now it comes first, for every frame from a client or the netvm.
  So ARP and the answers to the firewall's own DNS queries are dropped then as well.
* A frame that there is no buffer for because the heap is full of holes (64 KB in one piece)
  is lost, and nothing else. One from a client ended the service of the client's interface,
  and one from the netvm kept its receive pages: after fifteen of 64 KB nothing arrived any more.
* Log a [net] line once a minute: frames, bytes and the average frame each way on the uplink
  and with the clients, listen-loop wake-ups and frames received per wake-up, notifications
  sent, grant copies, minor and major collections, NAT entries, what waits for slow clients and
  the frames dropped for them, and packets dropped for want of memory.
* Support clients that close and reconnect their vif (#230). A connection and a vif no longer
  share a lifetime: per-connection state is released on close, the IP frees immediately, and the
  vif is served again. A Windows guest closes its device at PnP start and on every driver restart.
* Contain client failures: an exception escaping Lwt.async took down the whole unikernel rather
  than one client, and reconnection makes three such paths routine (two of them pre-existing).
* client_eth: remove only our own IP entry. An HVM's two vifs share one IP, so cleanup for a
  client that was never admitted could evict the live one.
* Retry a failed reconnect instead of abandoning a live vif.
* Log the backend's vif type, so an HVM's two vifs are distinguishable.
* Let the toolstack remove a vif: a netvm change of a running client, a detach. Serving every
  closed vif again also served a removal again, so the backend directory stayed, libxl gave up
  after 10 s ("libxenlight failed to detach network device") and the client was left without
  network. A close with the backend's online key at 0, which only the toolstack sets, now ends
  the vif: its state goes to Closed and, a second later, its backend directory is removed, as
  xl devd does for a Linux backend (libxl fails a removal whose directory vanishes before it has
  read Closed). A guest that closes and reopens its device (Windows) keeps online at 1 and is
  still served again.
* Follow our netvm when it restarts. A restarted netvm keeps its IP, so QubesDB shows nothing,
  and the netfront never notices its backend going: the uplink stayed dead until the firewall
  was restarted. The uplink's backend is now watched in xenstore too (a new path, a state other
  than Connected, or the device gone); then the uplink is taken down, and rebuilt on the next
  device whose backend is still in its handshake. Changes noticed through QubesDB (another IP)
  and through xenstore go through one replacement, one at a time, at most one per 10 s.
* Clients: a qube that is destroyed while the firewall reads which clients there are ended the
  firewall (its directory in xenstore was listed and then not there any more). It is gone now,
  and the others stay. Any other error of xenstore there is logged, and the firewall looks
  again after 1 s, 2 s, 4 s and so on up to half a minute instead of ending.
* Log: a packet that is dropped, or an address that is wrong, made a line for each packet, some
  with a hex dump of it, which took as long as forwarding 30 packets. There is one line a minute
  now for each kind and client, without the dump: who sent it, to whom, what and why, and how
  many more there were since the last line. The same for ARP at the level info.
* Rules: `specialtarget=dns` together with `proto=` matched every destination of that protocol.
  It matches the DNS servers at port 53 now, UDP and TCP or the one `proto=` names, as in
  Qubes' own firewall.
* Rules: a `drop` rule with a `dsthost=` whose name cannot be resolved was skipped, so what it was
  to stop could pass by a later rule. It drops what reaches it now, as long as the name does not
  resolve. An `accept` rule with such a name is skipped, as before.
* Rules: they were read up to the first number that is missing. dom0 leaves out the numbers of
  rules for IPv6 addresses and of those that have expired, and what the rules after such a gap
  accept was dropped. All of them are read now, in their order. A key that is no rule, a rule for
  an IPv6 address and `specialtarget=dns` with `proto=icmp` block all traffic of the qube, as in
  Qubes' own firewall.
* Merged download frames reach a client in segments no larger than the sender's (536 bytes for
  smaller ones), whether the client takes aggregated frames or not. Several segments in a frame that
  the client's link carries, frames for a client without aggregated frames, and those of the slow
  path used to come in segments as large as the link: those may not fit a link behind a client that
  forwards, such as a VPN qube.

### 0.9.5 (2025-10-29)

- Update ARP entry behavior: the unikernel now responds with its MAC address for every APR request from a client. This fixes issues with some VPN clients (#221, @palainp, reviewed by @hannesm, fix confirmed by @pprudev).
- Fix HVM client handling: HVM Clients, such as Windows, have two network interfaces but only use one. This causes deadlock states because the connection protocol for one interface is not completed, leading the unikernel to wait for the client to shut down. Now, each connection uses its own thread, and the unikernel can handle Windows HVM (#219 @palainp).
- Add a GH action for code auto-formatting (#217 @hannesm).
- Update to OCaml 5.3 + Mirage ecosystem (4.9 in #215 @hannesm and 4.10 in #216 @palainp).

### 0.9.4 (2025-02-10)

- Fix an issue when qubes-mirage-firewall is used a a mullvad AppVM client. If
  our netvm does not reply to our ARP requests we can not construct the ethernet
  header. However in Linux VMs, Qubes adds a default netvm address associated to
  `fe:ff:ff:ff:ff:ff`, so if ARP fails, we fall back on that address.
  (#213, @palainp, reported in the Qubes forum #212, reviewed by @hannesm)

### 0.9.3 (2025-01-04)

- Fix an issue when qubes-mirage-firewall is used along with *BSD sys-net
  (#209, @palainp, reported in the Qubes forum #208, reviewed by @dinosaure)

### 0.9.2 (2024-10-16)

- Code refactoring and improvements (#197, @dinosaure)
- Build tooling updates: opam 2.2.1, solo5 0.9, mirage 4.8.1 (#199, #201, #202,
  #203, @hannesm)

### 0.9.1 (2024-05-10)

- Drop astring dependency, update mirage-net-xen, and OCaml 4.14.2 -- the
  latest LTS release (#193, @hannesm)
- Allow the firewall to use domains requests in rules (#193, @palainp,
  reported in the Qubes forum, fix confirmed by @neoniobium)

### 0.9.0 (2024-04-24)

- Fix an incorrect free memory estimation (fix in mirage/ocaml-solo5#135
  @palainp)
- Update to mirage 4.5.0, allowing openBSD to be used as netvm (#146 reported
  by @Szewcson), and recover from a netvm change (#156 reported by @xaki-23)
  (#178 @palainp)

### 0.8.6 (2023-11-08)

- Fix Docker build issue with newest SELinux policies (#183 @palainp, reported
  by @Szewcson)
- Update build script (change to debian repositories, update debian image, update
  opam-repository commit, set commit for opam-overlay and mirage-overlay) (#184
  @palainp, reported by @ben-grande)
- Update disk usage value during local compilation (#186 @palainp, reported by
  @ben-grande)

### 0.8.5 (2023-07-05)

- Remove memreport to Xen to avoid Qubes trying to get back some memory
  (#176 @palainp)
- Use bookworm and snapshot.notset.fr debian packages for reproducibility
  (#175 @palainp)

### 0.8.4 (2022-12-07)

- Fix remote denial of service due to excessive console output (#166 @burghardt,
  fix in solo5/solo5#538 by @palainp)
- Use Ubuntu container for build, now GitHub action, ./build-with-docker.sh and
  builds.robur.coop are synchronized (and result in the same artifact)
  (#164 @hannesm)

### 0.8.3 (2022-11-11)

- Fix "DNS issues", a firewall ruleset with a domain name lead to 100% CPU usage
  (reported by fiftyfourthparallel on
  https://forum.qubes-os.org/t/mirage-firewall-0-8-2-broken-new-users-should-install-0-8-1/14566,
  re-reported by @palainp in #158, fixed by @hannesm in mirage/mirage-nat#48
  (release 3.0.1)) - underlying issue was a wrong definition of `is_port_free`
  (since 3.0.0, used since mirage-qubes-firewall 0.8.2).
- Fix "crash on downstream vm start", after more than 64 client VMs have been
  connected and disconnected with the qubes-mirage-firewall (reported by @xaki23
  in #155, fixed by @hannesm in #161) - underlying issue was a leak of xenstore
  watchers and a hard limit in xen on the amount of watchers
- Fix "detach netvm fails" (reported by @rootnoob in #157, fixed by @palainp
  in mirage/mirage-net-xen#105 (release 2.1.2)) - underlying issue was that the
  network interface state was never set to closed, but directly removed
- Fix potential DoS in handling DNS replies (#162 @hannesm)
- Avoid potential forever loop in My_nat.free_udp_port (#159 @hannesm)
- Assorted code removals (#161 @hannesm)
- Update to dns 6.4.0 changes (#154, @hannesm)

### 0.8.2 (2022-10-12)

- Advise to use 32 MB memory, which is sufficient (#150, @palainp)
- Improve documentation (#150, @palainp)
- Remove unneeded memory management code and log messages (#150, @palainp)
- Use mirage-nat 3.0.0, remove global mutable state (#151, @hannesm)

### 0.8.1 (2022-09-14)

- support qrexec protocol version 3 (@reynir @palainp in mirage-qubes 0.9.3)
- remove special DNS rule (which used to be required for Qubes 3, issue #63, fix #142, @hannesm)
- use DNS servers from QubesDB instead of hardcoded ones for evaluation of the DNS rule (#142 @hannesm)
- remove the GUI code (not needed in Qubes 4.1 anymore, issue #62, fix #144, @palainp)
- trigger GC slightly earlier (at < 50% free space, issue #143, fix #147, @palainp)

### 0.8.0

The major change is to use PVH instead of PV. The effort was in solo5 (https://github.com/solo5/solo5) which since 0.6.6 supports Xen and PVH (developed by @mato, with some fixes (multiboot, mem size computed uniformly, not skipping first token of command line arguments) by @marmarek, @xaki23, @palainp, and @hannesm).

Another user-visible change is that the DNS resolver is read from QubesDB /qubes-primary-dns instead of using a hardcoded IP address (@palainp and @hannesm).

Also, the qrexec version negotiation has been implemented (in mirage-qubes by @reynir).

Thanks to @palainp and @winux138 keeping track of memory allocation has been improved, and also memory can be freed now.

This release uses the latest mirage release (4.2.1). It can be built with a Fedora 35 container. It uses OCaml 4.14.0.

Thanks to @talex5 for lots of code cleanups, reviews, and merges. Also thanks to @xaki23 for early and detailed feedback. Testing was done by @Tommytran732 and @Szewcson. Thanks to @burghardt for documentation improvements.

### 0.7.1

Bugfixes:

- More robust parsing of IP address in Xenstore, which may contain both IPv4 and IPv6 addresses (@linse, #103, reported by @grote)

- Avoid stack overflow with many connections in the NAT table (@linse and @hannesm, reported by @talex5 in #105, fixed by mirage-nat 2.2.2 release)

### 0.7

This version adapts qubes-mirage-firewall with
- dynamic rulesets via QubesDB (as defined in Qubes 4.0), and
- adds support for DNS hostnames in rules, using the pf-qubes library for parsing.

The DNS client is provided by DNS (>= 4.2.0) which uses a cache for name lookups. Not every packet will lead to a DNS lookup if DNS rules are in place.

A test unikernel is available in the test subdirectory.

This project was done by @linse and @yomimono in summer 2019, see PR #96.

Additional changes and bugfixes:

- Support Mirage 3.7 and mirage-nat 2.0.0 (@hannesm, #89).
  The main improvement is fragmentation and reassembly support.

- Use the smaller OCurrent images as the base for building the Docker images (@talex5, #80).
  - Before: 1 GB (ocaml/opam2:debian-10-ocaml-4.08)
  - Now: 309 MB (ocurrent/opam:alpine-3.10-ocaml-4.08)

- Removed unreachable `Lwt.catch` (@hannesm, #90).

Documentation:

- Add note that AppVM used to build from source may need a private image larger than the default 2048MB (@marmot1791, #83).

- README: create the symlink-redirected docker dir (@xaki23, #75). Otherwise, installing the docker package removes the dangling symlink.

- Note that mirage-firewall cannot be used as UpdateVM (@talex5, #68).

- Fix ln(1) call in build instructions (@jaseg, #69). The arguments were backwards.

Keeping up with upstream changes:

- Support mirage-3.7 via qubes-builder (@xaki23, #91).

- Remove unused `Clock` argument to `Uplink` (@talex5, #90).

- Rename things for newer mirage-xen versions (@xaki23, #80).

- Adjust to ipaddr-4.0.0 renaming `_bytes` to `_octets` (@xaki23, #75).

- Use OCaml 4.08.0 for qubes-builder builds (was 4.07.1) (@xaki23, #75).

- Remove netchannel pin as 1.11.0 is now released (@talex5, #72).

- Remove cmdliner pin as 1.0.4 is now released (@talex5, #71).


### 0.6

Changes to rules language:

- Allow naming hosts (@talex5, #54).
  Previously, we passed in the interface, from which it was possible (but a
  little difficult) to extract the IP address and compare with some predefined
  ones. Now, we allow the user to list IP addresses and named tags for them,
  which can be matched on easily.

- Add some types to the rules (@talex5, #54).
  Before, we inferred the types from `rules.ml` and then the compiler checked that
  it was consistent with what `firewall.ml` expected. If it wasn't then it
  reported the problem as being with `firewall.ml`, which could be confusing to
  users.

- Give exact types for `Packet.src` (@talex5, #54).
  Before, the packet passed to `rules.ml` could have any host as its `src`.
  Now, `from_client` knows that `src` must be a `Client`,
  and `from_netvm` knows that `src` is `External` or `NetVM`.

- Combine `Client_gateway` and `Firewall_uplink` (@talex5, #64).
  Before, we used `Client_gateway` for the IP address of the firewall on the client network
  and `Firewall_uplink` for its address on the uplink network.
  However, Qubes 4 uses the same IP address for both, so we can't separate these any longer,
  and there doesn't seem to be any advantage to keeping them separate anyway.

Bug fixes:

- Upgrade to latest mirage-nat to fix ICMP (@yomimono, @linse, #55).
  Now ping and traceroute should work. Reported by @xaki23.

- Respond to ARP requests for `*.*.*.1` (@talex5, #61).
  This is a work-around to get DHCP working with HVM domains.
  Reported by @cgchinicz.
  See: https://github.com/QubesOS/qubes-issues/issues/5022

- Force backend MAC to `fe:ff:ff:ff:ff:ff` to fix HVM clients (@talex5, #61).
  Xen appears to configure the same MAC address for both the frontend and
  backend in XenStore. This works if the client uses just a simple ethernet
  device, but fails if it connects via a bridge. HVM domains have an associated
  stub domain running qemu, which provides an emulated network device. The stub
  domain uses a bridge to connect qemu's interface with eth0, and this didn't
  work. Force the use of the fixed version of mirage-net-xen, which no longer
  uses XenStore to get the backend MAC, and provides a new function to get the
  frontend one.

- Wait if dom0 is slow to set the network configuration (@talex5, #60).
  Sometimes we boot before dom0 has put the network settings in QubesDB.
  If that happens, log a message, wait until the database changes, and retry.

Reproducible builds:

- Add patch to cmdliner for reproducible build (@talex5, #52).
  See https://github.com/dbuenzli/cmdliner/pull/106

- Use source date in .tar.bz2 archive (@talex5, #49).
  All files are now added using the date the `build-with-docker` script was last changed.
  Since this includes the hash of the result, it should be up-to-date.
  This ensures that rebuilding the archive doesn't change it in any way.
  Reported by Holger Levsen.

Documentation changes:

- Added example rules showing how to block access to an external service or
  allow SSH between AppVMs (@talex5, #54). Requested at
  https://groups.google.com/d/msg/qubes-users/BnL0nZGpJOE/61HOBg1rCgAJ.

- Add overview of the main components of the firewall in the README (@talex5, #54).

- Link to security advisories from README (@talex5, #58).

- Clarify how to build from source (@talex5, #51).

- Remove Qubes 3 instructions (@talex5, #48).
  See https://www.qubes-os.org/news/2019/03/28/qubes-3-2-has-reached-eol/

### 0.5

- Update to the latest mirage-net-xen, mirage-nat and tcpip libraries (@yomimono, @talex5, #45, #47).
  In iperf benchmarks between a client VM and sys-net, this more than doubled the reported bandwidth!

- Don't wait for the Qubes GUI daemon to connect before attaching client VMs (@talex5, #38).
  If the firewall is restarted while AppVMs are connected, qubesd tries to
  reconnect them before starting the GUI agent. However, the firewall was
  waiting for the GUI agent to connect before handling the connections. This
  led to a 10s delay on restart for each client VM. Reported by @xaki23.

- Add stub makefile for qubes-builder (@xaki23, #37).

- Update build instructions for latest Fedora (@talex5, #36). `yum` no longer exists.
  Also, show how to create a symlink for `/var/lib/docker` on build VMs that aren't standalone.
  Reported by @xaki23.

- Add installation instructions for Qubes 4 (@yomimono, @reynir, @talex5, #27).

- Use `Ethernet_wire.sizeof_ethernet` instead of a magic `14` (@hannesm, #46).

### 0.4

- Add support for HVM guests (needed for Qubes 4).

- Add support for disposable VMs.

- Drop frames if an interface's queue gets too long.

- Show the packet when failing to add a NAT rule. The previous message was
  just: `WRN [firewall] Failed to add NAT rewrite rule: Cannot NAT this packet`

### 0.3

- Add support for NAT of ICMP queries (e.g. pings) and errors (e.g. "Host unreachable").
  Before, these packets would be dropped.

- Use an LRU cache to avoid running out of memory and needing to reset the table.
  Should avoid any more out-of-memory bugs.

- Pass around parsed packets rather than raw ethernet frames.

- Pin Docker base image to a specific hash. Requested by Joanna Rutkowska.

- Update for Mirage 3.

- Remove non-Docker build instructions. Fedora 24 doesn't work with opam
  (because the current binary release of aspcud's clasp binary segfaults, which
  opam reports as `External solver failed with inconsistent return value.`).

### 0.2

Build:

- Add option to build with Docker. This fixes opam-repository to a known commit
  for reproducible builds. It also displays the actual and expected SHA hashes
  after building.

Bug fixes:

- Updated README: the build also requires "patch". Reported by William Waites.
- Monitor set of client interfaces, not client domains. Qubes does not remove
  the client directory itself when the domain exits. This prevented clients
  from reconnecting. This may also make it possible to connect clients to the
  firewall via multiple interfaces, although this doesn't seem useful.
- Handle errors writing to client. mirage-net-xen would report `Netback_shutdown`
  if we tried to write to a client after it had disconnected. Now we just log
  this and continue.
- Ensure that old client has quit before adding new one. Not sure if this can
  happen, but it removes a TODO from the code.
- Allow clients to have any IP address. We previously assumed that Qubes would
  always give clients IP addresses on a particular network. However, it is not
  required to do this and in fact uses a different network for disposable VMs.
  With this change:
  - We no longer reject clients with unknown IP addresses.
  - The `Unknown_client` classification is gone; we have no way to tell the
    difference between a client that isn't connected and an external address.
  - We now consider every client to be on a point-to-point link and do not
    answer ARP requests on behalf of other clients. Clients should assume their
    netmask is `255.255.255.255` (and ignore `/qubes-netmask`). This allows
    disposable VMs to connect to the firewall but for some reason they don't
    process any frames we send them (we get their ARP requests but they don't
    get our replies). Taking eth0 down in the disp VM, then bringing it back up
    (and re-adding the routes) allows it to work.
- Cope with writing a frame failing. If a client disconnects suddenly then we
  may get an error trying to map its grant to send the frame.
- Survive death of our GUId connection to dom0. We don't need the GUI anyway.
- Handle `Out_of_memory` adding NAT entries. Because hash tables resize in big
  steps, this can happen even if we have a fair chunk of free memory.
- Calculate checksums even for `Accept` action. If packet has been NAT'd then we
  certainly need to recalculate the checksum, but even for direct pass-through
  it might have been received with an invalid checksum due to checksum offload.
  For now, recalculate full checksum in all cases.
- Log correct destination for redirected packets. Before, we always said it was
  going to "NetVM".
- If we can't find a free port, reset the NAT table.
- Reset NAT table if memory gets low.

Other changes:

- Report current memory use to XenStore.
- Reduce logging verbosity.
- Avoid using `Lwt.join` on listening threads.
  `Lwt.join` only reports an error if _both_ threads fail.
- Keep track of transmit queue lengths. Log if we have to wait to send a frame.
- Use mirage-logs library for log reporter.
- Respond to `WaitForSession` commands (we're always ready!).
- Log `SetDateTime` messages from dom0 (we still don't actually update our clock,
  though).

Updates for upstream library changes:

- Updates for mirage 2.9.0.
  - Use new name for uplink device (`0`, not `tap0`).
  - Don't configure logging - mirage does that for us now.
- Remove tcpip pin. The 2.7.0 release has the checksum feature we need.
- Remove mirage-xen pin. mirage-xen 2.4.0 has been released with the required
  features (also fixes indentation problem reported by @cfcs).
- Add ncurses-dev to required yum packages. The ocamlfind package has started
  listing this as a required dependency for some reason, although it appears
  not to need it. Reported by cyrinux.
- Add work-around for Qubes passing Linux kernel arguments. With the new
  Functoria release of Mirage, these unrecognised arguments prevented the
  unikernel from booting. See: https://github.com/mirage/mirage/issues/493
- Remove mirage-logs pin. Now available from the main repository.
- Remove mirage-qubes pin.
  mirage-qubes 0.2 has been released, and supports the latests Logs API.
- Remove mirage-net-xen pin.
  Version 1.5 has now been released, and includes netback support.
- Update to new Logs API.
- Remove pin for mirage-clock-xen. New version has been released now.

### 0.1

Initial release.
