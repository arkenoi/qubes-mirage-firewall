(* Two clients of the firewall and their connections through its NAT table:
   what one of them sends does nothing to the other's.

   The neighbours, and how the firewall connects to them: world.ml. Each
   case has a world of its own. *)

open Wire
open World

(* messages of the firewall's own that a user would see *)
let logged = ref 0

let () =
  Logs.set_reporter
    { Logs.report = (fun _ level ~over k msgf ->
          (match level with Logs.Error | Logs.Warning -> incr logged | _ -> ());
          msgf (fun ?header:_ ?tags:_ fmt -> Format.ikfprintf (fun _ -> over (); k ()) Format.str_formatter fmt)) }

let in_world case =
  Hashtbl.reset Qubes.DB.commits;
  let w = make_world ~gso:true ~blank:true ~b_gso:true ~client_gso:true () in
  case w;
  List.iter (client_leaves w) [ w.a; w.b ];
  if Option.is_some w.router.uplink && not (netvm_leaves w) || grants () <> 0 then bad "%d grants left when all are gone" (grants ())

(* as dom0 changes them *)
let set_rules w c rules =
  let module M = Qubes.DB.KeyMap in
  let root = Dao.db_root c.ip in
  Qubes.DB.commit root (M.of_seq (List.to_seq (List.mapi (fun i r -> (Printf.sprintf "%s/%04d" root i, r)) rules)));
  turn w

(* ---- packets ---- *)

let ids = ref 0

(* the one frame of a short packet *)
let frame ~macs ~src ~dst ~proto payload =
  incr ids;
  match ipv4_frames ~id:(!ids land 0xffff) ~macs ~src ~dst ~proto payload with
  | [ d ] -> d
  | _ -> failwith "too long for a frame"

(* what an IP packet is made of: without the frame's header, and a frame's payload *)
let packet d = String.sub d 14 (be16 d 16)
let inside d = String.sub d 34 (be16 d 16 - 20)
let address d at = Ipaddr.V4.of_octets_exn (String.sub d at 4)
let src d = address d 26 and dst d = address d 30
let show d = Printf.sprintf "%s to %s, protocol %d" (Ipaddr.V4.to_string (src d)) (Ipaddr.V4.to_string (dst d)) (Char.code d.[23])

(* what the netvm and a client got since this was last asked *)
let at_netvm w = let l = List.rev_map (fun (s : Nv.skb) -> s.data) w.read in w.read <- []; l
let at c =
  let l = List.rev_map (fun f -> String.concat "" (List.map snd f.slots)) c.p.Linux_netfront.got in
  c.p.got <- []; l

let forget w = ignore (at_netvm w, at w.a, at w.b)

let from_client w c ~dst ~proto payload =
  Linux_netfront.send c.p (frame ~macs:(mac_fcb, c.mac) ~src:c.ip ~dst ~proto payload);
  turn w

let from_uplink w ?(src = server) ?(dst = fw_ip) ~proto payload =
  Nv.send w.nv (frame ~macs:(mac_fu, mac_nvb) ~src ~dst ~proto payload);
  turn w

(* nobody got anything *)
let nothing w fmt =
  Printf.ksprintf (fun what ->
      let got who = List.iter (fun d -> bad "%s: %s gets %s" what who (show d)) in
      got "the netvm" (at_netvm w); got "A" (at w.a); got "B" (at w.b)) fmt

let one w who fmt =
  Printf.ksprintf (fun what ->
      let l = match who with `Netvm -> at_netvm w | `Client c -> at c in
      (match l with [ _ ] -> () | l -> bad "%s: %d frames arrive" what (List.length l));
      nothing w "%s, others" what;
      match l with d :: _ -> d | [] -> frame ~macs:(mac_a, mac_a) ~src:fw_ip ~dst:fw_ip ~proto:1 (String.make 64 '\000')) fmt

(* ---- flows ---- *)

(* a client's packet to the server, and the server's to it, on one flow: the
   transport's part, from [src] port or id [at] on *)
type protocol = { name : string; proto : int; out : src:Ipaddr.V4.t -> dst:Ipaddr.V4.t -> int -> string;
                  back : src:Ipaddr.V4.t -> dst:Ipaddr.V4.t -> int -> string; port_out : int; port_back : int }

let tcp ~flags ~src ~dst ~sport ~dport =
  let d = tcp_frame ~macs:(mac_a, mac_a) ~src ~dst ~sport ~dport ~seq:1000 ~ack:7777 ~flags "data" in
  inside d

(* [port_out], [port_back]: where the client's port, or the ping's id, is *)
let protocols =
  [ { name = "UDP"; proto = 17; out = (fun ~src ~dst p -> udp ~src ~dst ~sport:p ~dport:4500 "question");
      back = (fun ~src ~dst p -> udp ~src ~dst ~sport:4500 ~dport:p "answer"); port_out = 0; port_back = 2 };
    { name = "TCP"; proto = 6; out = (fun ~src ~dst p -> tcp ~flags:0x10 ~src ~dst ~sport:p ~dport:443);
      back = (fun ~src ~dst p -> tcp ~flags:0x10 ~src ~dst ~sport:443 ~dport:p); port_out = 0; port_back = 2 };
    { name = "ping"; proto = 1; out = (fun ~src:_ ~dst:_ p -> echo ~typ:8 ~id:p ~seq:1 "question");
      back = (fun ~src:_ ~dst:_ p -> echo ~typ:0 ~id:p ~seq:1 "answer"); port_out = 4; port_back = 4 } ]

(* the client's flow to the server from its port: its port at the firewall *)
let opens w c ?(to_ = server) p port =
  from_client w c ~dst:to_ ~proto:p.proto (p.out ~src:c.ip ~dst:to_ port);
  let d = one w `Netvm "%s's %s" (Ipaddr.V4.to_string c.ip) p.name in
  be16 d (34 + p.port_out)

(* the packet at a client to which the server's on that flow becomes *)
let answered w c p port nat =
  from_uplink w ~proto:p.proto (p.back ~src:server ~dst:fw_ip nat);
  let d = one w (`Client c) "the answer to %s's %s" (Ipaddr.V4.to_string c.ip) p.name in
  if Ipaddr.V4.compare (dst d) c.ip <> 0 || be16 d (34 + p.port_back) <> port then
    bad "the answer to %s's %s is %s, port %d" (Ipaddr.V4.to_string c.ip) p.name (show d) (be16 d (34 + p.port_back));
  d

(* ---- ICMP errors ---- *)

(* type, code and the message's second word: all that quote a packet *)
let errors = [ ("port unreachable", 3, 3, 0); ("fragmentation needed", 3, 4, 1280); ("source quench", 4, 0, 0);
               ("redirect", 5, 1, 0x0a890001); ("time exceeded", 11, 0, 0); ("parameter problem", 12, 0, 0) ]

(* the message about [quoted], an IP packet: its header and up to 64 bytes *)
let error (_, typ, code, word) quoted =
  let quoted = String.sub quoted 0 (min 84 (String.length quoted)) in
  let b = Bytes.make (8 + String.length quoted) '\000' in
  Bytes.set_uint8 b 0 typ; Bytes.set_uint8 b 1 code; set32 b 4 word;
  Bytes.blit_string quoted 0 b 8 (String.length quoted);
  set16 b 2 (lnot (sum16 (Bytes.to_string b) 0 (Bytes.length b)) land 0xffff);
  Bytes.to_string b

(* The error in frame [d] is the one it was, about a packet from [src] to
   [dst] with the port, or the ping's id, [port] at [at] *)
let is_error (name, typ, code, word) d ~from ~to_ ~src:s ~dst:t ~at port =
  let same = Ipaddr.V4.compare in
  let q = String.sub d 42 (String.length d - 42) in
  let frame_of q = String.make 14 '\000' ^ q in
  if Char.code d.[23] <> 1 || same (src d) from <> 0 || same (dst d) to_ <> 0 then bad "%s arrives as %s" name (show d)
  else if Char.code d.[34] <> typ || Char.code d.[35] <> code || be32 d 38 <> word then
    bad "%s arrives as type %d, code %d, %d" name (Char.code d.[34]) (Char.code d.[35]) (be32 d 38)
  else if same (src (frame_of q)) s <> 0 || same (dst (frame_of q)) t <> 0 || be16 q (20 + at) <> port then
    bad "%s is about %s, port %d" name (show (frame_of q)) (be16 q (20 + at));
  if not (ipv4_ok d && ipv4_ok (frame_of q)) || sum16 d 34 (be16 d 16 - 20) <> 0xffff then bad "%s: a checksum is wrong" name

let drop_all = [ "action=drop" ]

(* An error is translated by the packet it quotes, whose addresses its sender
   writes: B's is to be about a packet to B, or it goes nowhere. *)
let about_others p =
  in_world (fun w ->
      let nat = opens w w.a p 40000 in
      let at_a = answered w w.a p 40000 nat in
      let sent = frame ~macs:(mac_a, mac_a) ~src:fw_ip ~dst:server ~proto:p.proto (p.out ~src:fw_ip ~dst:server nat) in
      logged := 0;
      List.iter (fun rules ->
          set_rules w w.b rules;
          List.iter (fun ((name, _, _, _) as e) ->
              List.iter (fun (what, quoted) ->
                  List.iter (fun to_ ->
                      from_client w w.b ~dst:to_ ~proto:1 (error e (packet quoted));
                      nothing w "B's %s to %s about %s" name (Ipaddr.V4.to_string to_) what)
                    [ server; w.a.ip; fw_ip; netvm_ip ])
                [ ("A's packet as it left", sent); ("the answer A got", at_a) ];
              (* nor A's about a packet that did not come to it *)
              from_client w w.a ~dst:server ~proto:1 (error e (packet sent));
              nothing w "A's %s about its own packet" name) errors) [ drop_all; [ "action=accept" ] ];
      if !logged > 2 then bad "%d messages in the log" !logged;
      ignore (answered w w.a p 40000 nat));
  verdict "a client's ICMP errors about another's %s go nowhere" p.name

(* The errors that belong to a client's own flow, both ways *)
let about_own p =
  in_world (fun w ->
      let c = w.b and router = ip "198.51.100.7" in
      let nat = opens w c p 40000 in
      let got = answered w c p 40000 nat in
      List.iter (fun ((name, _, _, _) as e) ->
          from_client w c ~dst:server ~proto:1 (error e (packet got));
          is_error e (one w `Netvm "the client's %s" name) ~from:fw_ip ~to_:server ~src:server ~dst:fw_ip ~at:p.port_back nat;
          List.iter (fun to_ ->
              from_client w c ~dst:to_ ~proto:1 (error e (packet got));
              nothing w "the client's %s to %s, not where the packet came from" name (Ipaddr.V4.to_string to_))
            [ router; w.a.ip; fw_ip; netvm_ip ];
          List.iter (fun from ->
              from_uplink w ~src:from ~proto:1
                (error e (packet (frame ~macs:(mac_a, mac_a) ~src:fw_ip ~dst:server ~proto:p.proto (p.out ~src:fw_ip ~dst:server nat))));
              is_error e (one w (`Client c) "a router's %s" name) ~from ~to_:c.ip ~src:c.ip ~dst:server ~at:p.port_out 40000)
            [ router; server ]) errors);
  verdict "ICMP errors about a client's own %s arrive, both ways" p.name

(* The uplink's are about what we sent there *)
let from_the_uplink p =
  in_world (fun w ->
      let nat = opens w w.a p 40000 in
      let at_a = answered w w.a p 40000 nat in
      List.iter (fun ((name, _, _, _) as e) ->
          let about what ?dst quoted =
            from_uplink w ?dst ~proto:1 (error e (packet quoted));
            nothing w "%s about %s" name what in
          let out ~src nat = frame ~macs:(mac_a, mac_a) ~src ~dst:server ~proto:p.proto (p.out ~src ~dst:server nat) in
          about "the answer A got" at_a;
          about "the answer A got, to A" ~dst:w.a.ip at_a;
          about "A's packet before it was translated" (out ~src:w.a.ip 40000);
          about "a packet of someone else's" (out ~src:(ip "10.137.0.6") nat);
          about "a flow we do not have" (out ~src:fw_ip (nat lxor 1));
          let whole = out ~src:fw_ip nat in
          about "a packet cut short" (String.sub whole 0 16 ^ "\000\024" ^ String.sub whole 18 20)) errors);
  verdict "the uplink's ICMP errors that are not about a %s packet of ours go nowhere" p.name

(* Between clients there is no NAT: their rules decide, and the error is
   about a packet of the one it goes to *)
let between_clients () =
  in_world (fun w ->
      let e = List.hd errors in
      let ask () =
        from_client w w.a ~dst:w.b.ip ~proto:17 (udp ~src:w.a.ip ~dst:w.b.ip ~sport:5000 ~dport:5001 "question");
        one w (`Client w.b) "A's datagram for B" in
      from_client w w.b ~dst:w.a.ip ~proto:1 (error e (packet (ask ())));
      is_error e (one w (`Client w.a) "B's port unreachable") ~from:w.b.ip ~to_:w.a.ip ~src:w.a.ip ~dst:w.b.ip ~at:0 5000;
      let q = ask () in
      set_rules w w.b drop_all;
      from_client w w.b ~dst:w.a.ip ~proto:1 (error e (packet q));
      nothing w "B's port unreachable, when B may send A nothing");
  verdict "ICMP errors between clients go by the sender's rules"

(* A's flow to an address where a client comes up later: that client's
   packets to the flow's port at the firewall are from the server's address,
   but they do not come from the uplink. *)
let later_a_client p =
  in_world (fun w ->
      let addr = ip "10.137.0.22" in
      let nat = opens w w.a ~to_:addr p 40000 in
      client_leaves w w.b;
      w.b <- client_arrives w.router ~dom:dom_b2 ~ip:addr ~mac:(mac "00:16:3e:5e:6c:16") ~gso:true drop_all;
      turn w; forget w;
      from_client w w.b ~dst:fw_ip ~proto:p.proto (p.back ~src:addr ~dst:fw_ip nat);
      nothing w "its packet to that port");
  verdict "a client with the address of the server of another's %s does not answer it" p.name

(* A's flow to a client goes past NAT, but while there is no client with that
   address, it is one to the outside: before the client has started, and while
   it starts again. As soon as it is there the flow is between clients, on the
   same port, and is answered. *)
let to_a_client_that_starts p =
  in_world (fun w ->
      let addr = ip "10.137.0.22" in
      let a's what who =
        from_client w w.a ~dst:addr ~proto:p.proto (p.out ~src:w.a.ip ~dst:addr 40000);
        one w who "A's %s %s" p.name what in
      let is_a's d = Ipaddr.V4.compare (src d) w.a.ip = 0 && be16 d (34 + p.port_out) = 40000 in
      let starts dom =
        w.b <- client_arrives w.router ~dom ~ip:addr ~mac:(mac "00:16:3e:5e:6c:16") ~gso:true [ "action=accept" ];
        turn w; forget w;
        let d = a's "when it is there" (`Client w.b) in
        if not (is_a's d) then bad "A's %s arrives as %s, port %d" p.name (show d) (be16 d (34 + p.port_out));
        from_client w w.b ~dst:(src d) ~proto:p.proto (p.back ~src:addr ~dst:(src d) (be16 d (34 + p.port_out)));
        let d = one w (`Client w.a) "the answer to A's %s" p.name in
        if Ipaddr.V4.compare (src d) addr <> 0 || be16 d (34 + p.port_back) <> 40000 then
          bad "the answer to A's %s is %s, port %d" p.name (show d) (be16 d (34 + p.port_back)) in
      let other = opens w w.a p 40000 in
      client_leaves w w.b;
      ignore (a's "before it has started" `Netvm);
      starts dom_b2;
      client_leaves w w.b;
      ignore (a's "while it is away" `Netvm);
      starts dom_b3;
      ignore (answered w w.a p 40000 other));
  verdict "a client's %s to a qube that is just starting is answered once it is there" p.name

(* A netvm that is connected to us as a client is (one that runs a BSD): what
   comes from it comes from the uplink, its own address too. *)
let netvm_as_client () =
  in_world (fun w ->
      if not (netvm_leaves w) then bad "the uplink does not stop";
      w.router.uplink_lost <- false;
      client_leaves w w.b;
      w.b <- client_arrives w.router ~dom:dom_b2 ~ip:netvm_ip ~mac:mac_nvb ~gso:true drop_all;
      turn w; forget w;
      let sent ~src ~proto payload =
        Linux_netfront.send w.b.p (frame ~macs:(mac_fcb, mac_nvb) ~src ~dst:fw_ip ~proto payload); turn w in
      List.iter (fun p ->
          List.iter (fun (what, to_) ->
              from_client w w.a ~dst:to_ ~proto:p.proto (p.out ~src:w.a.ip ~dst:to_ 40000);
              let out = one w (`Client w.b) "A's %s to %s" p.name what in
              let nat = be16 out (34 + p.port_out) in
              sent ~src:to_ ~proto:p.proto (p.back ~src:to_ ~dst:fw_ip nat);
              let d = one w (`Client w.a) "the answer to A's %s from %s" p.name what in
              if Ipaddr.V4.compare (dst d) w.a.ip <> 0 || be16 d (34 + p.port_back) <> 40000 then
                bad "the answer to A's %s from %s is %s" p.name what (show d);
              (* only A may complain of that packet: nobody outside has seen it *)
              sent ~src:server ~proto:1 (error (List.hd errors) (packet d));
              nothing w "the server's error about the answer to A's %s from %s" p.name what;
              let e = List.nth errors 1 in
              sent ~src:netvm_ip ~proto:1 (error e (packet out));
              is_error e (one w (`Client w.a) "its error about A's %s to %s" p.name what)
                ~from:netvm_ip ~to_:w.a.ip ~src:w.a.ip ~dst:to_ ~at:p.port_out 40000)
            [ ("a server", server); ("the netvm", netvm_ip) ]) protocols;
      (* about what never came from it: one line in the log for all, at most *)
      logged := 0;
      for k = 1 to 100 do
        let p = List.nth protocols (k mod 3) in
        from_client w w.a ~dst:netvm_ip ~proto:1
          (error (List.nth errors (k mod 6))
             (packet (frame ~macs:(mac_a, mac_a) ~src:netvm_ip ~dst:w.a.ip ~proto:p.proto (p.back ~src:netvm_ip ~dst:w.a.ip k))));
        nothing w "A's error about no %s of the netvm's" p.name
      done;
      if !logged > 1 then bad "%d messages in the log about 100 errors" !logged;
      let ports () = List.map (fun p ->
          from_client w w.a ~dst:netvm_ip ~proto:p.proto (p.out ~src:w.a.ip ~dst:netvm_ip 40000);
          be16 (one w (`Client w.b) "A's %s to the netvm" p.name) (34 + p.port_out)) protocols in
      let before = ports () in
      client_leaves w w.b;
      w.b <- client_arrives w.router ~dom:dom_b3 ~ip:netvm_ip ~mac:mac_nvb ~gso:true drop_all;
      turn w; forget w;
      if ports () <> before then bad "A's connections to the netvm have other ports when it is back");
  verdict "a netvm connected as a client: answers and ICMP errors arrive"

(* ---- a connection's life in the table ---- *)

(* The client's next packet on its flow leaves from port [nat], and what is
   sent there comes to it *)
let still_has w c p port nat =
  let now = opens w c p port in
  if now <> nat then bad "%s's %s leaves from port %d, before from %d" (Ipaddr.V4.to_string c.ip) p.name now nat;
  ignore (answered w c p port nat)

(* The table is full of B's connections, many times over. A's do not pay for
   them, idle ones neither, and B still gets its newest. *)
let many_connections () =
  in_world (fun w ->
      let a's = List.map (fun p -> (p, opens w w.a p 40000)) protocols in
      let newest = ref [] in
      List.iter (fun p ->
          for k = 1 to 6000 do
            let nat = opens w w.b p (1024 + k) in
            if k = 6000 then newest := (p, 1024 + k, nat) :: !newest
          done) protocols;
      List.iter (fun (p, nat) -> ignore (answered w w.a p 40000 nat); still_has w w.a p 40000 nat) a's;
      List.iter (fun (p, port, nat) -> still_has w w.b p port nat) !newest;
      let tcp, udp, icmp = My_nat.sizes w.router.nat in
      if tcp > 4375 || udp > 625 || icmp > 100 then bad "%d, %d and %d entries" tcp udp icmp);
  verdict "a client's many connections push out its own, not another client's"

(* A client sends and gets no answer for long, and others open connections
   to the same server meanwhile. Its port is still its own. *)
let one_port_each p =
  in_world (fun w ->
      let state = Random.get_state () in
      let nat = opens w w.a p 40000 in
      for k = 1 to 3000 do
        ignore (opens w w.b p (1024 + k));
        if k mod 25 = 0 then ignore (opens w w.a p 40000)
      done;
      Random.set_state state; (* the port that is drawn next is A's *)
      let b = opens w w.b p 50000 in
      if b = nat then bad "B's flow leaves from the port of A's";
      still_has w w.a p 40000 nat;
      still_has w w.b p 50000 b);
  verdict "two clients' %s to one server never have one port" p.name

(* New rules cut the client's connections, both ways, and no one else's *)
let new_rules () =
  in_world (fun w ->
      List.iter (fun c -> set_rules w c [ "action=accept" ]) [ w.a; w.b ];
      let flows c = List.map (fun p -> (p, opens w c p 40000)) protocols in
      let a's = flows w.a and b's = flows w.b in
      List.iter (fun (p, nat) -> ignore (answered w w.a p 40000 nat)) a's;
      set_rules w w.a drop_all;
      List.iter (fun (p, nat) ->
          from_uplink w ~proto:p.proto (p.back ~src:server ~dst:fw_ip nat);
          nothing w "the answer to A's %s, when A may do nothing any more" p.name;
          from_client w w.a ~dst:server ~proto:p.proto (p.out ~src:w.a.ip ~dst:server 40000);
          nothing w "A's %s, when A may do nothing any more" p.name) a's;
      List.iter (fun (p, nat) -> still_has w w.b p 40000 nat) b's;
      set_rules w w.a [ "action=accept" ];
      List.iter (fun (p, nat) -> still_has w w.a p 40000 nat) (flows w.a));
  verdict "new rules cut a client's connections, both ways"

(* A packet waits for the address of a rule's dsthost. What the rules say then
   counts only if they are still the client's, and the packet still goes from
   that client to the same kind of place. *)
let waits_for_dns () =
  let p = List.hd protocols in
  let addr = ip "10.137.0.22" and to_ = ip "10.137.0.23" in
  let while_waiting what ?(sent = 0) ?(two_vifs = false) change =
    in_world (fun w ->
        let answer, answered = Lwt.wait () in
        let arrives dom =
          client_arrives w.router ~dom ~ip:addr ~mac:(mac "00:16:3e:5e:6c:16") ~gso:true
            ~serve:(fun vif ip -> Dispatcher.add_client Mtime_clock.elapsed_ns (fun _ -> answer) [] ~router:w.router vif ip ()
                       ~cleanup_tasks:(Cleanup.create ())) [] in
        client_leaves w w.b;
        let other = lazy (arrives dom_b3) in
        if two_vifs then ignore (Lazy.force other);
        w.b <- arrives dom_b2;
        let b = w.b and rules = [ "action=accept dsthost=example.com" ] in
        set_rules w b rules;
        forget w;
        let ask () = from_client w b ~dst:to_ ~proto:p.proto (p.out ~src:addr ~dst:to_ 40000) in
        let connections = My_nat.sizes w.router.nat in
        ask ();
        nothing w "a packet that waits for the address of a dsthost";
        change w b other;
        forget w;
        Lwt.wakeup_later answered (Ok (60l, Ipaddr.V4.Set.singleton to_));
        turn w;
        let n = List.length (at_netvm w) in
        if n <> sent then bad "%s: %d packets go out" what n;
        nothing w "%s" what;
        if sent = 0 && My_nat.sizes w.router.nat <> connections then bad "%s: a connection is opened" what) in
  while_waiting "nothing changes" ~sent:1 (fun _ _ _ -> ());
  while_waiting "the client may do nothing any more" (fun w b _ -> set_rules w b drop_all);
  while_waiting "the client has left" (fun w b _ -> client_leaves w b);
  while_waiting "the client has come back" (fun w b other -> client_leaves w b; w.b <- Lazy.force other; turn w);
  (* an HVM's two: the rules of the vif that is left are the ones that count *)
  while_waiting "one of the client's two vifs has gone, and it may do nothing any more" ~two_vifs:true (fun w b other ->
      client_leaves w b; w.b <- Lazy.force other; set_rules w w.b drop_all);
  while_waiting "a client comes up where it goes" (fun w _ _ ->
      w.b <- client_arrives w.router ~dom:dom_b4 ~ip:to_ ~mac:(mac "00:16:3e:5e:6c:17") ~gso:true drop_all;
      turn w);
  verdict "a packet that waits for DNS opens no connection that the rules of now were not asked about"

(* A client's connections go with its vif, but not if another vif with its
   address is there. *)
let gone () =
  in_world (fun w ->
      let start f = Linux_netfront.set_dom dom_fw; Lwt.async f in
      start (fun () -> Dispatcher.wait_clients Mtime_clock.elapsed_ns (fun _ -> Lwt.return (Error (`Msg "no dns"))) [] () w.router);
      let addr = ip "10.137.0.22" in
      let b = w.b in
      (* the address is what wait_clients takes a client up for *)
      let arrives ?(rules = []) dom =
        w.b <- client_arrives w.router ~dom ~ip:addr ~mac:(mac "00:16:3e:5e:6c:16") ~gso:true
            ~serve:(fun _ ip -> xs_write_key (client_back dom ^ "/ip") (Ipaddr.V4.to_string ip); Lwt.return_false) rules;
        turn w; forget w;
        w.b in
      let leaves c =
        client_leaves w c;
        start (fun () -> Xen_os.Xs.rm None (client_back c.p.dom));
        turn w in
      let flows c = List.map (fun p -> (p, opens w c p 40000)) protocols in
      let a's = flows w.a in
      let sizes = My_nat.sizes w.router.nat in
      let c = arrives dom_b2 in
      set_rules w c [ "action=accept" ];
      let c's = flows c in
      List.iter (fun (p, nat) -> ignore (answered w c p 40000 nat)) c's;
      leaves c;
      if My_nat.sizes w.router.nat <> sizes then bad "its connections are still there";
      let c = arrives ~rules:[ "action=accept" ] dom_b3 in
      List.iter (fun (p, nat) ->
          from_uplink w ~proto:p.proto (p.back ~src:server ~dst:fw_ip nat);
          nothing w "the answer to the %s of the client that had its address" p.name) c's;
      (* An HVM's second vif, or its next one, waits for the address: the
         connections of the one that has it stay, and go when that goes *)
      let c's = flows c in
      let d = arrives ~rules:[ "action=accept" ] dom_b4 in
      w.b <- c;
      List.iter (fun (p, nat) -> still_has w c p 40000 nat) c's;
      leaves c;
      w.b <- d;
      forget w;
      List.iter (fun (p, nat) ->
          from_uplink w ~proto:p.proto (p.back ~src:server ~dst:fw_ip nat);
          nothing w "the answer to the %s of the vif that had the address before" p.name) c's;
      let d's = flows d in
      (* the other one is back, and waits *)
      let c = arrives ~rules:[ "action=accept" ] dom_b3 in
      w.b <- d;
      List.iter (fun (p, nat) -> still_has w d p 40000 nat) d's;
      leaves c;
      forget w;
      List.iter (fun (p, nat) -> still_has w d p 40000 nat) d's;
      (* it shuts down, and all its rules are removed before its vif is *)
      client_leaves w d;
      set_rules w d [];
      let e = arrives dom_b2 in
      leaves d;
      forget w;
      List.iter (fun (p, nat) ->
          from_uplink w ~proto:p.proto (p.back ~src:server ~dst:fw_ip nat);
          nothing w "the answer to the %s its last vif has sent" p.name;
          from_client w e ~dst:server ~proto:p.proto (p.out ~src:addr ~dst:server 40000);
          nothing w "the %s its last vif has sent, when it has no rules" p.name) d's;
      leaves e;
      if My_nat.sizes w.router.nat <> sizes then bad "the last one's connections are still there";
      List.iter (fun (p, nat) -> still_has w w.a p 40000 nat) a's;
      w.b <- b);
  verdict "a client's connections go with the last vif of its address"

(* ---- the firewall's own queries (my_dns.ml), among the clients' UDP ---- *)

let query w = My_nat.free_udp_port w.router.nat ~src:fw_ip ~dst:w.config.dns ~dst_port:53

(* a datagram from there to a port of the firewall's: whether the DNS client
   got it. If not, the clients are to be asked. *)
let is_answer w ~src ~sport port =
  from_uplink w ~src ~proto:17 (udp ~src ~dst:fw_ip ~sport ~dport:port "answer");
  match Lwt_mvar.take_available w.dns with
  | None -> false
  | Some (_, data) -> if data <> "answer" then bad "the DNS client got %S" data; true

(* only what comes from the port of the server that was asked *)
let only_answers w port =
  if not (is_answer w ~src:w.config.dns ~sport:53 port) then bad "the DNS client did not get its answer";
  nothing w "the answer to the firewall's query";
  List.iter (fun (what, src, sport) ->
      if is_answer w ~src ~sport port then bad "the DNS client got a datagram from %s" what;
      nothing w "a datagram from %s" what)
    [ ("another server", server, 53); ("the other resolver", w.config.dns2, 53); ("another port", w.config.dns, 5353) ]

let own_queries () =
  let p = List.hd protocols in
  in_world (fun w ->
      let state = Random.get_state () in
      let nat = opens w w.a p 40000 in
      Random.set_state state; (* the port that is drawn next is A's *)
      let port, give_back = query w in
      if port <> nat then bad "the query leaves from port %d, not %d" port nat;
      ignore (answered w w.a p 40000 nat);
      only_answers w port;
      give_back ();
      if is_answer w ~src:w.config.dns ~sport:53 port then bad "the DNS client got an answer after its query";
      nothing w "an answer after the query";
      ignore (answered w w.a p 40000 nat));
  verdict "a client's UDP gets its answers while a query of the firewall's has its port";
  in_world (fun w ->
      let resolver = w.config.dns in
      let ask c port =
        from_client w c ~dst:resolver ~proto:17 (udp ~src:c.ip ~dst:resolver ~sport:port ~dport:53 "question");
        be16 (one w `Netvm "%s's query" (Ipaddr.V4.to_string c.ip)) 34 in
      let answered c port nat =
        if is_answer w ~src:resolver ~sport:53 nat then bad "the DNS client got the answer to a client's query";
        let d = one w (`Client c) "the answer to %s's query" (Ipaddr.V4.to_string c.ip) in
        if be16 d 36 <> port then bad "it is for port %d" (be16 d 36) in
      let state = Random.get_state () in
      let a = ask w.a 40000 in
      Random.set_state state;
      let port, give_back = query w in
      if port = a then bad "the firewall's query leaves from the port of A's";
      Random.set_state state;
      let b = ask w.b 40000 in
      if b = a || b = port then bad "B's query leaves from the port of another";
      answered w.a 40000 a; answered w.b 40000 b;
      only_answers w port;
      give_back ();
      answered w.a 40000 a; answered w.b 40000 b);
  verdict "the clients' queries and the firewall's to one resolver never have one port"

(* So many queries are out that no free port is found: those after them share
   one, which no connection ever has. *)
let last_resort () =
  let state = Random.get_state () in
  in_world (fun w ->
      (* the first port drawn in this world is the one. No query has needed it
         yet, and the port that is drawn next is the same again. *)
      Random.set_state state;
      let udp = List.hd protocols in
      let last = 1024 + Random.int (0xffff - 1024) in
      Random.set_state state;
      if opens w w.a udp 40000 = last then bad "a client's UDP leaves from the port before a query does";
      let out = Hashtbl.create 50000 in
      let rec go () =
        let port, give_back = query w in
        if Hashtbl.mem out port then port
        else begin Hashtbl.add out port give_back; go () end in
      let port = go () in
      if port <> last then bad "the port is %d, not %d" port last;
      if Hashtbl.length out < 10000 then bad "no free port after %d queries" (Hashtbl.length out);
      let again, give_back = query w in
      Hashtbl.iter (fun p back -> if p <> port then back ()) out;
      if again = port then give_back ();
      only_answers w port;
      for k = 1 to 3000 do
        if opens w w.b udp (1024 + k) = port then bad "a client's UDP leaves from the port"
      done);
  verdict "queries for which there is no free port still get their answers"

let () =
  List.iter about_others protocols;
  List.iter about_own protocols;
  List.iter from_the_uplink protocols;
  between_clients ();
  List.iter later_a_client protocols;
  List.iter to_a_client_that_starts protocols;
  netvm_as_client ();
  many_connections ();
  List.iter one_port_each protocols;
  new_rules ();
  waits_for_dns ();
  gone ();
  own_queries ();
  last_resort ();
  Printf.printf "SUMMARY %d passed, %d failed\n" !passes !failures;
  if !failures > 0 then exit 1
