(* The firewall's neighbours stop answering, come and go while it waits for
   one of them. Whoever waited for the one that is gone is to be let go, and
   after that the frames of all the others are to pass as if nothing had
   happened: each at once, with nothing sent after it to push it on. And no
   page stays shared with a netvm that has left.

   The neighbours, and how the firewall connects to them: world.ml. Each
   case has a world of its own.

   neighbours_test.exe [CASE...]   those named only *)

open Linux_netfront
open World

(* a frame that starts a page, its checksum blank: as few slots as can be,
   one for an ordinary frame *)
let paged ?(gso = 0) d = { d; gso; blank = true; f = lay_out ~gso_size:gso [ (0, String.length d) ] (Wire.blank d) }
let one_slot d = paged d

(* [k] frames of the server's on the connection, in one go: how many of them
   the client gets *)
let arrive w fl k =
  fl.from.p.got <- [];
  for _ = 1 to k do Nv.send w.nv (down fl 1000) done;
  turn w;
  List.length fl.from.p.got

(* [k] frames of the client's, in one push: how many of them the netvm gets *)
let reach w fl k =
  w.read <- [];
  send w fl.from (List.init k (fun _ -> one_slot (data fl 100)));
  let mine (s : Nv.skb) = Wire.be16 s.data 34 = fl.nat && Wire.payload s.data = 100 in
  let n = List.length (List.filter mine w.read) in
  w.read <- [];
  n

(* the connection goes on, both ways *)
let goes_on w fl =
  let each what f = List.iter (fun k ->
      let n = f w fl k in
      if n <> k then bad "%d frames %s client %d in one go: %d arrive" k what fl.from.p.dom n) [ 1; 1; 5; 1; 16; 1; 40 ] in
  each "for" arrive;
  each "of" reach

(* Frames of the client's until its ring stays full: the firewall takes no
   more of them *)
let fill w fl frame =
  let p = fl.from.p in
  let rec go n =
    let s = frame () in
    if transmit p s.f then go (n + 1)
    else begin
      push p;
      turn w;
      if transmit p s.f then go (n + 1) else n
    end in
  go 0

(* what was shared before the case's world was made *)
let base = ref 0

let nothing_shared () =
  if grants () <> !base then bad "%d pages still shared with the netvm that left" (grants () - !base)

(* another netvm takes the place of this one, whose uplink may be [closed]
   already *)
let next_netvm ?(dom = dom_nv2) ?(closed = false) w =
  if not (netvm_leaves w) && not closed then bad "the old uplink did not stop";
  nothing_shared ();
  w.unanswered <- [||]; (* there is nobody to answer them *)
  w.answering <- true;
  w.nv <- netvm_arrives ~gso:true ~blank:true ~dom w.config w.router;
  turn w;
  w.read <- []

(* The netvm answers nothing: client A's frames fill the uplink's ring and
   then its own, the firewall's answer to the netvm's request for its address
   waits behind them, and a frame of client B's behind that. Then it is
   replaced. *)
let full w =
  let fl = to_server w ~sport:36000 and fl_b = to_server w ~sport:36001 ~from:(fun w -> w.b) in
  w.answering <- false;
  let n = fill w fl (fun () -> one_slot (data fl 1448)) in
  Nv.send w.nv (arp_request ());
  turn w;
  send w w.b [ one_slot (data fl_b 1448) ];
  next_netvm w;
  goes_on w fl;
  goes_on w fl_b;
  Printf.sprintf "the netvm is replaced with the uplink's ring full (%d frames sent), an ARP reply and another client's frame waiting" n

(* The netvm answers nothing for a while: client A's frames fill the uplink's
   ring and then its own, and behind them waits what the uplink's listen loop
   has to send on the uplink itself, its answer to the netvm's request for the
   firewall's address. Then the netvm answers again, all it has read at once or
   one slot at a time; or it has answered before it asks, with one event for
   both. Only that loop takes the answers, which its own frame waits for. *)
let pause how w =
  let fl = to_server w ~sport:36200 and fl_b = to_server w ~sport:36201 ~from:(fun w -> w.b) in
  w.answering <- false;
  let n = fill w fl (fun () -> one_slot (data fl 1448)) in
  if how = `Together then begin
    Nv.answer w.nv (Nv.answers w.unanswered);
    w.unanswered <- [||];
    w.read <- []
  end;
  Nv.send w.nv (arp_request ());
  turn w;
  if w.read = [] then bad "nothing goes on until the netvm sends one more event";
  while how = `Slowly && w.unanswered <> [||] do
    Nv.answer w.nv [ List.hd (Nv.answers w.unanswered) ];
    w.unanswered <- Array.sub w.unanswered 1 (Array.length w.unanswered - 1);
    turn w
  done;
  w.answering <- true;
  turn w; (* it answers what it has read, *)
  turn w; (* and takes what waited for that *)
  goes_on w fl;
  goes_on w fl_b;
  Printf.sprintf "the netvm answers again%s after the uplink's ring was full (%d frames sent), with an ARP reply waiting"
    (match how with `At_once -> "" | `Slowly -> ", one slot at a time," | `Together -> ", and asks for our address with that,") n

(* Two frames were on their way when client B left, one for the fast path and
   one that it does not take. They do not go back to the netvm, and what comes
   behind them does not wait: neither for room in the uplink's ring, full of
   client A's frames that the netvm does not answer, nor, with the next netvm,
   for the address that this one has yet to say. *)
let late w =
  let fl = to_server w ~sport:36300 and fl_b = to_server w ~sport:36301 ~from:(fun w -> w.b) in
  let come () =
    List.iter (Nv.send w.nv) [ down fl_b 1000; down ~ip_options:"\001\001\001\000" fl_b 1000 ];
    let n = arrive w fl 5 in
    if n <> 5 then bad "behind a frame for a client that has left come 5: %d arrive" n in
  client_leaves w w.b;
  w.answering <- false;
  let n = fill w fl (fun () -> one_slot (data fl 1448)) in
  w.read <- [];
  come ();
  w.answering <- true;
  turn w;
  turn w;
  if List.exists (fun (s : Nv.skb) -> String.sub s.data 30 4 = Ipaddr.V4.to_octets b_ip) w.read then
    bad "a frame for a client that has left goes back to the netvm";
  goes_on w fl;
  if not (netvm_leaves w) then bad "the old uplink did not stop";
  w.nv <- netvm_arrives ~gso:true ~blank:true ~dom:dom_nv2 w.config w.router;
  come ();
  goes_on w fl;
  Printf.sprintf "frames for a client that has left are dropped, and nothing waits (the uplink's ring full: %d frames sent)" n

(* Client B takes nothing any more: its receive ring fills, and the netvm's
   next frames for it wait in the firewall's memory. Then the netvm is
   replaced, and client B takes its frames again. *)
let held w =
  let fl = to_server w ~sport:37000 and fl_b = to_server w ~sport:37001 ~from:(fun w -> w.b) in
  w.b.reading <- false;
  for _ = 1 to 3 do ignore (arrive w fl_b 100) done;
  next_netvm w;
  w.b.reading <- true;
  turn w;
  goes_on w fl;
  goes_on w fl_b;
  "the netvm is replaced while some of its frames wait for a client's receive slots"

(* Client B takes nothing for a while, and the netvm goes on sending to it: 256
   frames go to its receive ring, and the others wait. Then client B gets them
   all, in order. *)
let order w =
  let fl = to_server w ~sport:37010 ~from:(fun w -> w.b) in
  w.b.p.got <- [];
  w.b.reading <- false;
  let seqs = List.init 400 (fun k -> 9000 + (1000 * k)) in
  List.iteri (fun k seq -> Nv.send w.nv (down ~seq fl 1000); if k mod 50 = 49 then turn w) seqs;
  if w.b.p.got <> [] then bad "client B gets frames while it takes none";
  w.b.reading <- true;
  turn w;
  let got = List.rev_map (fun f -> Wire.be32 (bytes_of f) 38) w.b.p.got in
  if got <> seqs then
    bad "client B gets %d of 400 frames, %s" (List.length got) (if List.sort compare got = got then "in order" else "not in order");
  goes_on w fl;
  "a client that has taken nothing for a while gets the netvm's frames in order"

(* how many of the client's transmit requests the firewall has answered *)
let answered c =
  let ring = Io_page.to_cstruct (Option.get (Xen_os.Xen.granted c.p.tx_gref)) in
  Int32.to_int (Cstruct.LE.get_uint32 ring 8)

(* the memory that holds frames for clients, and the frames there was no room
   for *)
let waiting () = !Netif.Totals.waiting
let dropped () = !Netif.Totals.waiting_dropped

(* Client B takes nothing: whatever is for it waits for one of its receive
   requests *)
let b_full w fl_b =
  w.b.reading <- false;
  for _ = 1 to 4 do ignore (arrive w fl_b 64) done

(* One of 201 frames of client A's, the 101st, has to wait, for room in client
   B's receive ring or in the uplink's transmit ring. Those before it are
   answered all the same: a frontend that waits for room to send may post
   nothing until then. For client B the frame waits in memory, and those after
   it are answered as well. For the netvm A's listen loop waits, and those
   after it with the frame; when the netvm goes on, they are answered too.
   Either way the frame arrives, once. *)
let answers who w =
  let fl = to_server w ~sport:37100 and fl_b = to_server w ~sport:37101 ~from:(fun w -> w.b) in
  let to_b = flow w.a b_ip ~sport:7000 ~dport:80 in
  let before = answered w.a in
  let sends others waits =
    let frames k = List.init k (fun _ -> one_slot (data others 1448)) in
    send w w.a (frames 100 @ [ one_slot (data waits 100) ] @ frames 100);
    answered w.a - before in
  (match who with
   | `Client ->
     b_full w fl_b;
     let n = sends fl to_b in
     if n <> 201 then bad "%d of client A's 201 frames are answered while the 101st waits" n;
     w.b.p.got <- [];
     w.b.reading <- true;
     turn w;
     let n = List.length (List.filter (fun f -> Wire.be16 (bytes_of f) 34 = 7000) w.b.p.got) in
     if n <> 1 then bad "client B gets client A's frame %d times once it takes its own" n
   | `Netvm ->
     w.answering <- false;
     ignore (fill w fl_b (fun () -> one_slot (data fl_b 1448)));
     w.read <- [];
     let n = sends to_b fl in
     if n < 100 || n = 201 then bad "%d of client A's 201 frames are answered while the 101st waits" n;
     w.answering <- true;
     turn w;
     turn w;
     let n = answered w.a - before in
     if n <> 201 then bad "%d of client A's 201 frames are answered once the netvm goes on" n;
     let n = List.length (List.filter (fun (s : Nv.skb) -> Wire.be16 s.data 34 = fl.nat) w.read) in
     if n <> 1 then bad "the netvm gets client A's frame %d times" n);
  goes_on w fl;
  goes_on w fl_b;
  Printf.sprintf "a client's frames are answered while one of them waits for %s"
    (match who with `Client -> "another client" | `Netvm -> "the netvm")

(* Client B asks for the firewall's address while it takes nothing, and the
   answers wait for its receive requests. Nothing else does: what B sends is
   taken, and the other clients' frames pass. A Mirage client that sends from
   its own listen loop takes nothing until there is room in its transmit
   ring. Then B takes its frames again, or it shuts down and starts anew. *)
let arp how w =
  let fl = to_server w ~sport:37150 and fl_b = to_server w ~sport:37151 ~from:(fun w -> w.b) in
  let ask =
    let d = arp_request ~mac:w.b.mac ~ip:w.b.ip () in
    { d; gso = 0; blank = false; f = lay_out ~flags:0 ~gso_size:0 [ (0, String.length d) ] d } in
  let frames k = List.init k (fun _ -> one_slot (data fl_b 1448)) in
  let reply = (* to the byte *)
    let of_fw = Macaddr.to_octets mac_fcb and of_b = Macaddr.to_octets w.b.mac in
    of_b ^ of_fw ^ "\x08\x06\x00\x01\x08\x00\x06\x04\x00\x02" ^ of_fw ^ Ipaddr.V4.to_octets fw_ip ^ of_b ^ Ipaddr.V4.to_octets w.b.ip in
  let replies () = List.length (List.filter (fun f -> bytes_of f = reply) w.b.p.got) in
  b_full w fl_b;
  let before = answered w.b in
  w.b.p.got <- [];
  send w w.b (frames 100 @ [ ask; ask ] @ frames 100 @ [ ask ]);
  let n = answered w.b - before in
  if n <> 203 then bad "%d of the client's 203 frames are answered while the answer to its ARP requests waits" n;
  let n = arrive w fl 5 in
  if n <> 5 then bad "5 frames for another client meanwhile: %d arrive" n;
  (match how with
   | `Reads ->
     w.b.reading <- true;
     turn w;
     if replies () <> 3 then bad "%d ARP replies to three requests" (replies ());
     w.b.p.got <- [];
     send w w.b [ ask ];
     if replies () <> 1 then bad "%d ARP replies to the next request" (replies ());
     goes_on w fl;
     goes_on w fl_b
   | `Leaves ->
     client_leaves w w.b;
     goes_on w fl;
     w.b <- client_arrives w.router ~dom:dom_b2 ~ip:b_ip ~mac:mac_b ~gso:true [ "action=accept" ];
     turn w;
     goes_on w (to_server w ~sport:37152 ~from:(fun w -> w.b)));
  "only the answers wait for a client that asks for the firewall's address and takes nothing"
  ^ (match how with `Reads -> "" | `Leaves -> ", until it shuts down")

(* The netvm sends to both clients in turn, and client B takes its frames
   only now and then, or never. Client A does not notice: each of its frames
   arrives in the turn that brought it, and what it sends reaches the netvm. *)
let apart ?(big = false) how w =
  let fl = to_server w ~sport:37700 and fl_b = to_server w ~sport:37701 ~from:(fun w -> w.b) in
  let from_b = ref 0 and late = ref 0 and stuck = ref 0 and for_b = ref 0 in
  let before = dropped () in
  (* a big frame takes 12 pages and a descriptor: when 19 of them fill B's
     ring, 9 requests are left, which are not enough for the next one *)
  let to_b = down fl_b (if big then 33 * 1448 else 1000) and slots = if big then 13 else 1 in
  w.b.reading <- false;
  w.b.p.got <- [];
  for t = 1 to 60 do
    w.a.p.got <- [];
    let sent = ref 0 in
    for k = 1 to 30 do
      if (not big || k mod 10 = 0) && Nv.posted w.nv >= slots then begin
        Nv.send w.nv ~gso_size:(if big then 1448 else 0) to_b;
        incr for_b
      end;
      if Nv.posted w.nv > 0 then begin Nv.send w.nv (down fl 1000); incr sent end
    done;
    turn w;
    if !sent < 30 then incr stuck;
    if List.length w.a.p.got <> 30 then incr late;
    from_b := !from_b + reach w fl 5;
    match how with
    | `Every n when t mod n = 0 -> w.b.reading <- true; turn w; w.b.reading <- false
    | _ -> ()
  done;
  if !stuck > 0 then bad "in %d of 60 turns the firewall leaves the netvm no room for its frames" !stuck;
  if !late > 0 then bad "in %d of 60 turns client A does not get its 30 frames" !late;
  if !from_b <> 300 then bad "%d of client A's 300 frames reach the netvm" !from_b;
  w.b.reading <- true;
  turn w;
  let got = List.length w.b.p.got and lost = dropped () - before in
  if !for_b < 180 then bad "the netvm could send client B only %d frames" !for_b;
  if got + lost <> !for_b then bad "of %d frames client B gets %d, and %d are counted as dropped" !for_b got lost;
  goes_on w fl;
  goes_on w fl_b;
  Printf.sprintf "a client gets its frames at once while another one takes %s%s"
    (match how with `Never -> "none" | `Every n -> Printf.sprintf "its own every %dth turn" n)
    (if big then ", frames of 48 KB" else "")

(* [n] numbered frames of the server's for the client on the connection, which
   takes nothing: the numbers *)
let numbered ?(len = 1000) w fl n =
  let seqs = List.init n (fun k -> 9000 + (1000 * k)) in
  fl.from.p.got <- [];
  fl.from.reading <- false;
  List.iteri (fun k seq -> Nv.send w.nv (down ~seq fl len); if k mod 50 = 49 then turn w) seqs;
  seqs

(* Client B takes nothing while the netvm sends it 4,000 frames. Its receive
   ring takes 256, up to 1 MB wait in the firewall's memory, and the others
   are dropped. When it takes its frames again, it gets those that waited, in
   order and without a gap, and nothing is held any more. The next time it
   gets as many again. The memory is more than the frames' bytes: with short
   ones it is mostly what describes them, 30 words for each. *)
let kept w =
  let fl = to_server w ~sport:37800 ~from:(fun w -> w.b) in
  let most = 1024 * 1024 in
  let round len =
    let before = dropped () in
    let seqs = numbered ~len w fl 4000 in
    let held = waiting () and lost = dropped () - before in
    if held > most || held < most - 2048 then bad "%d bytes are held for a client that takes nothing" held;
    w.b.reading <- true;
    turn w;
    let got = List.rev_map (fun f -> Wire.be32 (bytes_of f) 38) w.b.p.got in
    let n = List.length got in
    if n + lost <> 4000 then bad "of 4000 frames the client gets %d, and %d are counted as dropped" n lost;
    if got <> List.filteri (fun k _ -> k < n) seqs then bad "the client does not get the first %d frames in order" n;
    if (n - 256) * (54 + len + 240) > most then bad "%d frames with %d bytes of data have waited in %d bytes of memory" (n - 256) len held;
    if waiting () <> 0 then bad "%d bytes are still held" (waiting ()) in
  List.iter round [ 1000; 1000; 10; 1000 ];
  goes_on w fl;
  "what a client has not taken waits for it, 1 MB at most"

(* As above, while others hold most of the 4 MB there are for all clients: B
   is given half of what they leave, so that the next one gets a share too. *)
let share w =
  let fl = to_server w ~sport:37810 ~from:(fun w -> w.b) in
  let all = 4 * 1024 * 1024 and others = 3500 * 1024 in
  Netif.Totals.waiting := waiting () + others;
  ignore (numbered w fl 1000);
  let held = waiting () - others and half = (all - others) / 2 in
  if abs (held - half) > 1500 then bad "%d bytes are held for a client while others leave %d" held (all - others);
  w.b.reading <- true;
  turn w;
  Netif.Totals.waiting := waiting () - others;
  if waiting () <> 0 then bad "%d bytes are still held" (waiting ());
  goes_on w fl;
  "all clients share the memory in which frames wait"

(* Frames of all sizes for client B, twice, aggregated ones among them and
   ones with a blank checksum: first it takes each at once, then only now and
   then. The second time it gets what it got the first time, with the same
   flags and segment sizes and in the same order, but for the frames that are
   counted as dropped. The aggregated ones are longer than the link: one that
   it carries would come as two. *)
let mixed w =
  let fl = to_server w ~sport:37820 ~from:(fun w -> w.b) in
  let frames = List.init 1500 (fun k ->
      let n = match int 4 with 0 -> 1461 + int 62000 | 1 -> 1461 + int 3000 | 2 -> int 100 | _ -> int 1449 in
      let d = down ~seq:(70000 * k) fl n and gso = if n > 1448 then 1448 else 0 in
      if int 2 = 0 then (Wire.blank d, 3, gso) else (d, 1, gso)) in
  let pass ~pauses =
    w.b.p.got <- [];
    w.b.reading <- not pauses;
    List.iteri (fun k (frame, flags, gso_size) ->
        if pauses && k > 300 && int 20 = 0 then w.b.reading <- not w.b.reading;
        if int 10 = 0 || Nv.posted w.nv < 20 then turn w;
        Nv.send w.nv ~flags ~gso_size frame) frames;
    w.b.reading <- true;
    turn w;
    List.rev_map (fun f -> (bytes_of f, first_flags f, gso_of f)) w.b.p.got in
  let before = dropped () in
  let all = pass ~pauses:false in
  if List.length all <> 1500 || dropped () <> before then bad "%d of 1500 frames arrive at once" (List.length all);
  let some = pass ~pauses:true in
  let rec within a b = match (a, b) with
    | [], _ -> true
    | _, [] -> false
    | x :: a', y :: b' -> if x = y then within a' b' else within a b' in
  let lost = dropped () - before in
  if not (within some all) then bad "the client gets other frames when it pauses, or in another order";
  if List.length some + lost <> 1500 then bad "it gets %d of 1500 frames, and %d are counted as dropped" (List.length some) lost;
  if lost = 0 || lost > 1300 then bad "%d of 1500 frames are dropped, which tests nothing" lost;
  if waiting () <> 0 then bad "%d bytes are still held" (waiting ());
  goes_on w fl;
  "frames of all sizes wait for a client that pauses, and reach it as they are"

(* Client B has taken nothing until its receive ring and its queue are full.
   Then it takes everything and posts its 256 requests again. In the same
   moment the netvm fills the uplink's receive ring with frames for it, and
   the firewall hears of the uplink first. What waited goes to the requests
   that are there, so that the queue has room for the new frames: none of
   them is dropped. *)
let room w =
  let fl = to_server w ~sport:37830 ~from:(fun w -> w.b) in
  List.iter (fun (len, gso_size) ->
      let sent = ref [] and next = ref 9000 in
      let slots = ((54 + len + 4095) / 4096) + if gso_size > 0 then 1 else 0 in
      let burst () =
        while Nv.posted w.nv >= slots do
          Nv.send w.nv ~gso_size (down ~seq:!next fl len);
          sent := !next :: !sent;
          next := !next + len
        done in
      let before = dropped () in
      w.b.p.got <- [];
      w.b.reading <- false;
      while dropped () = before do burst (); turn w done;
      let early = dropped () - before in
      let last = List.nth !sent early in
      burst ();
      w.b.reading <- true;
      take w.b.p;
      refill w.b.p;
      turn w;
      let late = dropped () - before - early in
      if late > 0 then bad "%d frames with %d bytes of data are dropped while the client has requests on its ring" late len;
      let got = List.rev_map (fun f -> Wire.be32 (bytes_of f) 38) w.b.p.got in
      let after = last + (early * len) in
      if late = 0 && got <> List.filter (fun seq -> seq <= last || seq > after) (List.rev !sent) then
        bad "the client does not get the frames in order";
      if waiting () <> 0 then bad "%d bytes are still held" (waiting ())) [ (1448, 0); (65000, 1448); (3000, 1448) ];
  goes_on w fl;
  "a frame is not dropped while its client has requests on its ring"

(* An aggregated frame waits for 17 requests of client B's. Then B posts 20,
   and short frames come that the firewall hears of first: the long one goes
   to them, three short ones follow, and the others wait. From here on one
   request is enough: when B posts 5, 5 frames go. *)
let fewer w =
  let fl = to_server w ~sport:37840 ~from:(fun w -> w.b) in
  let p = w.b.p in
  ignore (numbered w fl 256);
  Nv.send w.nv ~gso_size:1448 (down fl 65000);
  turn w;
  for k = 1 to 100 do Nv.send w.nv (down ~seq:(100000 + k) fl 10) done;
  let posts n =
    take p;
    p.got <- [];
    p.level <- n;
    refill p;
    turn w;
    take p;
    List.length p.got in
  let first = posts 20 in
  if first <> 4 then bad "20 requests: the client gets %d frames, not the long one and 3 short ones" first;
  let second = posts 5 in
  if second <> 5 then bad "5 requests: the client gets %d frames" second;
  let rest = posts 256 in
  if rest <> 92 then bad "enough requests: the client gets %d of the last 92 frames" rest;
  if waiting () <> 0 then bad "%d bytes are still held" (waiting ());
  w.b.reading <- true;
  turn w;
  goes_on w fl;
  "what waits goes on with the requests that the next frame needs"

(* Client B claims more receive requests than its ring holds, while frames
   wait for it. Its device is closed, what waited is let go, and the others
   go on. *)
let broken w =
  let fl = to_server w ~sport:37830 and fl_b = to_server w ~sport:37831 ~from:(fun w -> w.b) in
  ignore (numbered w fl_b 400);
  if waiting () = 0 then bad "nothing waits for the client";
  let ring = Io_page.to_cstruct (Option.get (Xen_os.Xen.granted w.b.p.rx_gref)) in
  set_dom w.b.p.dom;
  Cstruct.LE.set_uint32 ring 0 (Int32.add (Cstruct.LE.get_uint32 ring 0) 1000l);
  Xen_os.Eventchn.notify () w.b.p.port;
  turn w;
  if waiting () <> 0 then bad "%d bytes are held for a client whose device is closed" (waiting ());
  goes_on w fl;
  (* A tenth of a second later the firewall comes back to the vif, which it
     serves again only after a wait. The qube is killed, and the wait ends: or
     client B of the next case would have to wait. *)
  Unix.sleepf 0.11;
  set_dom dom_fw;
  Lwt_engine.iter false;
  Domains.run_until_idle ();
  now (Xen_os.Xs.rm None (Printf.sprintf "/local/domain/%d/device/vif/0" w.b.p.dom));
  Domains.run_until_idle ();
  "a client breaks the ring protocol while frames wait for it"

(* The netvm is replaced before it has said its address: it takes the request
   for that and does not answer. A frame of client A's waits for it. *)
let unknown w =
  let fl = to_server w ~sport:37200 and fl_b = to_server w ~sport:37201 ~from:(fun w -> w.b) in
  if not (netvm_leaves w) then bad "the old uplink did not stop";
  w.nv <- netvm_arrives ~gso:true ~blank:true ~dom:dom_nv2 w.config w.router;
  if not (transmit fl.from.p (one_slot (data fl 1448)).f) then bad "client A's ring is full";
  push fl.from.p;
  Domains.run_until_idle ();
  let slots = Nv.take w.nv in
  if not (List.for_all (function Nv.Skb s -> Wire.be16 s.data 12 = 0x0806 | _ -> false) (Nv.reads slots)) then
    bad "the netvm gets more than ARP packets";
  Nv.answer w.nv (Nv.answers slots);
  next_netvm ~dom:dom_nv w;
  goes_on w fl;
  goes_on w fl_b;
  "the netvm is replaced before it has said its address, with a client's frame waiting for that"

(* The netvm breaks the rings' protocol, while a frame of client A's waits for
   room in the uplink's: it has answered more than there was. That closes the
   uplink, and what waited for it is lost, but client A goes on: with client B
   at once, and with the next netvm. With
   [pages] it is an aggregated frame that waits, for the pages of those before
   it, which it gets when the uplink is closed already; the ring is full too,
   and a frame of client B's waits behind that one. *)
let breaks ~pages w =
  let fl = to_server w ~sport:37300 and fl_b = to_server w ~sport:37301 ~from:(fun w -> w.b) in
  let to_b = flow w.a b_ip ~sport:7000 ~dport:80 and to_a = flow w.b a_ip ~sport:7001 ~dport:80 in
  w.answering <- false;
  let n =
    if not pages then fill w fl (fun () -> one_slot (data fl 1448))
    else begin
      let large k = List.init k (fun _ -> paged ~gso:1448 (data ~segs:45 fl 65160)) in
      send w w.a (large 8);
      send w w.b (List.init 120 (fun _ -> one_slot (data fl_b 1448)));
      if Array.length w.unanswered <> 256 then bad "%d of the uplink's 256 slots are in use" (Array.length w.unanswered);
      send w w.a (large 1);
      send w w.b [ one_slot (data fl_b 1448) ];
      130
    end in
  Cstruct.LE.set_uint32 w.nv.ring 8 (Int32.of_int (w.nv.answered + 1000));
  Nv.event w.nv;
  turn w;
  List.iter (fun (from, to_, fl) ->
      to_.p.got <- [];
      send w from (List.init 5 (fun _ -> one_slot (data fl 100)));
      let k = List.length to_.p.got in
      if k <> 5 then bad "5 frames of client %d for the other one after that: %d arrive" from.p.dom k)
    [ (w.a, w.b, to_b); (w.b, w.a, to_a) ];
  next_netvm ~closed:true w;
  goes_on w fl;
  goes_on w fl_b;
  Printf.sprintf "the netvm answers more than there was, with the uplink's ring full (%d frames sent)%s: the clients go on" n
    (if pages then " and an aggregated frame waiting for pages" else "")

(* The netvm refuses all it has been sent, with every status there is for that
   (NULL only if it was offered no aggregated frames, or it says nothing of a
   request) and with some there are not, while a frame of client A's waits for
   room in the uplink's ring. Those frames are lost, as on a wire, and nothing
   else is: the one that waited has room now. *)
let refuses w =
  let fl = to_server w ~sport:37350 and fl_b = to_server w ~sport:37351 ~from:(fun w -> w.b) in
  let raised = ref [] in
  let hook = !Lwt.async_exception_hook in
  Lwt.async_exception_hook := (fun ex -> raised := Printexc.to_string ex :: !raised);
  w.answering <- false;
  let n = fill w fl (fun () -> one_slot (data fl 1448)) in
  let said = [| 0xffff; 0xfffe; 2; 5; 0x7fff; if w.router.client_gso then 0x8000 else 1 |] in
  let slots = w.unanswered in
  w.unanswered <- [||];
  Nv.answer w.nv (List.mapi (fun k (id, _) -> (id, said.(k mod Array.length said))) (Nv.answers slots));
  w.answering <- true;
  turn w;
  Lwt.async_exception_hook := hook;
  if !raised <> [] then bad "%d exceptions in detached threads, the last: %s" (List.length !raised) (List.hd !raised);
  if N.test_closed (Option.get w.router.uplink).net then bad "the uplink is closed";
  goes_on w fl;
  goes_on w fl_b;
  Printf.sprintf "the netvm refuses the %d frames in its ring of %d sent: those are lost, and all goes on" (Array.length slots) n

(* Every grant is in use when a frame of client A's needs one more page for
   the uplink, and by the time there is one again the netvm has left: it does
   not get the page. *)
let grant w =
  let fl = to_server w ~sport:37400 in
  w.answering <- false;
  for _ = 1 to 20 do ignore (transmit w.a.p (one_slot (data fl 1448)).f) done;
  let gate, open_ = Lwt.wait () in
  Xen_os.Stats.free_gate := gate;
  w.read <- [];
  push w.a.p;
  turn w;
  let n = List.length w.read in
  if n >= 20 then bad "no frame waits for a grant";
  if not (netvm_leaves w) then bad "the old uplink did not stop";
  Xen_os.Stats.free_gate := Lwt.return_unit;
  set_dom dom_fw;
  Lwt.wakeup open_ ();
  turn w;
  nothing_shared ();
  w.unanswered <- [||];
  w.answering <- true;
  w.nv <- netvm_arrives ~gso:true ~blank:true ~dom:dom_nv2 w.config w.router;
  turn w;
  goes_on w fl;
  Printf.sprintf "the netvm leaves while a client's frame (after %d) waits for a free grant" n

(* Client B takes nothing any more, and with its receive ring full it shuts
   down while frames wait for room there, the netvm's or client A's. Then B
   starts again. *)
let gone who w =
  let fl = to_server w ~sport:38000 and fl_b = to_server w ~sport:38001 ~from:(fun w -> w.b) in
  let to_b = flow w.a b_ip ~sport:7000 ~dport:80 in
  w.b.reading <- false;
  for _ = 1 to 3 do
    match who with
    | `Netvm -> ignore (arrive w fl_b 100)
    | `Client -> send w w.a (List.init 100 (fun _ -> one_slot (data to_b 100)))
  done;
  if waiting () = 0 then bad "nothing waits for the client";
  client_leaves w w.b;
  if waiting () <> 0 then bad "%d bytes are held for a client that has left" (waiting ());
  goes_on w fl;
  w.b <- client_arrives w.router ~dom:dom_b2 ~ip:b_ip ~mac:mac_b ~gso:true [ "action=accept" ];
  turn w;
  goes_on w (to_server w ~sport:38002 ~from:(fun w -> w.b));
  Printf.sprintf "a client shuts down while frames of %s wait for its receive slots, and starts again"
    (match who with `Netvm -> "the netvm's" | `Client -> "another client's")

(* Ten netvms, one after the other. There are 2,040 grants for all pages
   shared, and an uplink has 258 of them before it sends anything. *)
let changes w =
  let fl = to_server w ~sport:39000 and fl_b = to_server w ~sport:39001 ~from:(fun w -> w.b) in
  for k = 1 to 10 do
    if w.router.client_gso then begin
      w.read <- [];
      send w w.a (List.init 3 (fun _ -> aggregate ~gso:1448 fl 65160));
      if List.length w.read <> 3 then bad "3 aggregated frames: %d arrive" (List.length w.read)
    end;
    next_netvm ~dom:(if k land 1 = 1 then dom_nv2 else dom_nv) w;
    goes_on w fl;
    goes_on w fl_b
  done;
  "the netvm is replaced ten times, and gives back every page each time"

(* The netvm answers nothing for a while, and both clients send all they can,
   first in ordinary frames and then, if they may, in frames of 64 KB. What
   the firewall has written waits in the uplink's pages, which it keeps; what
   it has read and not written, in each client's listen loop, a chunk of at
   most 64 pages of frames. The README says how much memory that is. *)
let waits w =
  let on = w.router.client_gso in
  let fls = [ to_server w ~sport:36100; to_server w ~sport:36101 ~from:(fun w -> w.b) ] in
  let unsent () = Netif.Totals.(backends.rx_bytes - frontends.tx_bytes) in
  let kept frame =
    let before = unsent () in
    w.answering <- false;
    List.iter (fun fl -> ignore (fill w fl (fun () -> frame fl))) fls;
    let each = (unsent () - before) / 2 and pages = grants () - !base - idle_uplink in
    w.answering <- true;
    turn w; (* it answers what it has read, *)
    turn w; (* and takes what waited for that *)
    if unsent () <> before then bad "%d bytes still wait once the netvm answers" (unsent () - before);
    (pages, each) in
  let expect what want (pages, each) =
    if (pages, each) <> want then
      bad "%s: %d pages at the uplink and %d bytes in each client's loop, not %d and %d" what pages each (fst want) (snd want) in
  expect "ordinary frames" (128, 64 * 1514) (kept (fun fl -> one_slot (data fl 1448)));
  if on then expect "aggregated frames" (2 * 128, 4 * 65226) (kept (fun fl -> paged ~gso:1448 (data ~segs:45 fl 65160)));
  List.iter (goes_on w) fls;
  if on then "what waits for a netvm that answers nothing: with aggregated frames 128 pages (512 KB) and, for each client, 160 KB more than with ordinary ones"
  else "what waits for a netvm that answers nothing: 128 pages (512 KB) and, for each client, 95 KB"

(* with --client-gso off, on *)
let cases =
  let both = [ false; true ] in
  [ ("held", held, both); ("full", full, both); ("pause", pause `At_once, both);
    ("slowly", pause `Slowly, both); ("together", pause `Together, both); ("order", order, both); ("late", late, both);
    ("apart", apart `Never, both); ("apart-10", apart (`Every 10), both); ("apart-20", apart (`Every 20), both);
    ("apart-big", apart ~big:true `Never, both); ("apart-big-10", apart ~big:true (`Every 10), both);
    ("kept", kept, both); ("share", share, both); ("mixed", mixed, both);
    ("room", room, both); ("fewer", fewer, both); ("broken", broken, both);
    ("answers", answers `Client, both); ("answers-netvm", answers `Netvm, both);
    ("arp", arp `Reads, both); ("arp-gone", arp `Leaves, both); ("unknown", unknown, both);
    ("index", breaks ~pages:false, both); ("pages", breaks ~pages:true, [ true ]); ("refuses", refuses, both);
    ("grant", grant, both);
    ("gone", gone `Netvm, both); ("gone-client", gone `Client, both); ("changes", changes, both); ("waits", waits, both) ]

(* what the firewall logs of its writes to a neighbour that is gone is not
   shown *)
let () =
  Random.init 1;
  let named = List.tl (Array.to_list Sys.argv) in
  List.iter (fun client_gso ->
      Printf.printf "--client-gso=%b\n" client_gso;
      List.iter (fun (name, run, options) ->
          if List.mem client_gso options && (named = [] || List.mem name named) then begin
            base := grants ();
            let w = make_world ~gso:true ~blank:true ~b_gso:true ~client_gso () in
            let what = try run w with Failure m -> bad "%s" m; name in
            ignore (netvm_leaves w);
            nothing_shared ();
            verdict "%s" what
          end) cases) [ false; true ];
  (* An uplink has a timer, ARP's of 1.5 s, which ends at its next turn once
     the uplink is taken down, and goes on for ever otherwise. A client that has
     left has one as well, after which its keys are looked for once more: they
     are gone by then. That one can be a pause of 2 s or more, on a slow machine. *)
  Xen_os.Xs.reset ();
  let rec go_on turns =
    Unix.sleepf 0.1;
    set_dom dom_fw;
    Lwt_engine.iter false;
    Domains.run_until_idle ();
    let n = Lwt_engine.timer_count () in
    if turns > 1 && n > 0 then go_on (turns - 1) else n in
  let n = go_on 200 in
  if n > 0 then bad "%d of them go on" n;
  verdict "no uplink that is gone leaves a timer behind";
  Printf.printf "SUMMARY %d passed, %d failed\n" !passes !failures;
  if !failures > 0 then exit 1
