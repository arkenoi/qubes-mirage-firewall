(* The firewall's own DNS queries, for the names in its clients' rules: My_dns,
   which is the transport of ocaml-dns's client here, over the simulated Xen
   (world.ml). The netvm is the resolver, and the time is the test's own. *)

open Wire
open World
module D = Dns_client.Make (My_dns)

let there = ip "192.0.2.77"

let in_world case =
  Hashtbl.reset Qubes.DB.commits;
  let w = make_world ~gso:true ~blank:true ~b_gso:true ~client_gso:true () in
  case w;
  List.iter (client_leaves w) [ w.a; w.b ];
  if Option.is_some w.router.uplink && not (netvm_leaves w) then bad "the uplink does not stop"

let pass w = Sim_time.pass ~idle:(fun () -> turn w)

(* what the netvm got since this was last asked *)
let at_netvm w =
  turn w;
  let l = List.rev_map (fun (s : Nv.skb) -> s.data) w.read in
  w.read <- [];
  l

(* the query that has left: its port, and the message *)
let query w =
  match at_netvm w with
  | [ d ] when d.[23] = '\017' && String.sub d 30 4 = Ipaddr.V4.to_octets w.config.dns && be16 d 36 = 53 ->
      (be16 d 34, String.sub d 42 (be16 d 38 - 8))
  | l -> bad "%d frames have left, or not a query" (List.length l); (0, "")

let ids = ref 0

let answers w ?(src = w.config.dns) ?(sport = 53) port message =
  incr ids;
  let datagram = udp ~src ~dst:fw_ip ~sport ~dport:port message in
  List.iter (Nv.send w.nv) (ipv4_frames ~id:!ids ~macs:(mac_fu, mac_nvb) ~src ~dst:fw_ip ~proto:17 datagram);
  turn w

let is_query's w port = My_nat.dns_answer w.router.nat ~src:w.config.dns ~src_port:53 ~dst_port:port

(* A query waits for 5 s, and nothing else here for more than 1.5 s. *)
let in_time () =
  let late (s : Sim_time.sleeper) = (not s.off) && Int64.sub s.at !Sim_time.now > Sim_time.seconds 2. in
  if List.exists late !Sim_time.sleepers then bad "a query's time still runs"

(* nothing is left of the queries from [ports] *)
let forgotten w (dns : My_dns.t) ports =
  if not (My_dns.IM.is_empty dns.requests) then bad "%d queries are still known" (My_dns.IM.cardinal dns.requests);
  List.iter (fun port -> if is_query's w port then bad "port %d is still a query's" port) ports;
  in_time ()

let says what result expected =
  match Lwt.state result with
  | Lwt.Return (Ok s) when Some s = expected -> ()
  | Return (Ok s) -> bad "%s: the answer is %S" what s
  | Return (Error (`Msg m)) -> if expected <> None then bad "%s: %s" what m
  | Sleep -> bad "%s: it still waits" what
  | Fail e -> bad "%s: %s" what (Printexc.to_string e)

let waits what result = if not (Lwt.is_sleeping result) then bad "%s: it waits no more" what

let transport () =
  let in_world case =
    in_world (fun w ->
        case w (My_dns.create ~nameservers:(`Udp, [ (w.config.dns, 53) ]) ~timeout:5_000_000_000L
                  (w.router, Dispatcher.send_dns_client_query w.router, w.dns))) in
  let ask dns message = Linux_netfront.set_dom dom_fw; My_dns.send_recv dns message in
  in_world (fun w dns ->
      let a = ask dns "\x12\x34 a" in
      let port, message = query w in
      if message <> "\x12\x34 a" then bad "the query is %S" message;
      answers w port "\x12\x34 the answer";
      says "it" a (Some "\x12\x34 the answer");
      forgotten w dns [ port ]);
  verdict "a query gets its answer";

  (* ids are 16 bits, drawn at random *)
  in_world (fun w dns ->
      let a = ask dns "\x12\x34 a" in
      let port_a, _ = query w in
      let b = ask dns "\x12\x34 b" in
      let port_b, _ = query w in
      answers w port_a "\x12\x34 to a";
      says "the first" a (Some "\x12\x34 to a");
      waits "the first is answered, the second" b;
      answers w port_b "\x12\x34 to b";
      says "the second" b (Some "\x12\x34 to b");
      forgotten w dns [ port_a; port_b ]);
  verdict "two queries with one id get an answer each";

  in_world (fun w dns ->
      let a = ask dns "\x12\x34 a" in
      let port_a, _ = query w in
      let b = ask dns "\x56\x78 b" in
      let port_b, _ = query w in
      let nobody what ?src ?sport port message =
        answers w ?src ?sport port message;
        waits (what ^ ", the first") a;
        waits (what ^ ", the second") b in
      nobody "its id at the other's port" port_b "\x12\x34 no";
      nobody "another id" port_a "\x12\x35 no";
      nobody "another server" ~src:server port_a "\x12\x34 no";
      nobody "another port of the resolver" ~sport:54 port_a "\x12\x34 no";
      nobody "no id" port_a "\x12";
      answers w port_a "\x12\x34 to a";
      answers w port_b "\x56\x78 to b";
      says "the first" a (Some "\x12\x34 to a");
      says "the second" b (Some "\x56\x78 to b");
      forgotten w dns [ port_a; port_b ]);
  verdict "what comes to another port, or with another id, is not a query's answer";

  in_world (fun w dns ->
      let a = ask dns "\x12\x34 a" in
      let port, _ = query w in
      pass w 4.9;
      waits "4.9 s" a;
      pass w 0.2;
      says "5.1 s" a None;
      forgotten w dns [ port ];
      answers w port "\x12\x34 late";
      forgotten w dns [ port ]);
  verdict "a query without an answer ends after 5 s";

  in_world (fun w dns ->
      let a = ask dns "\x12\x34 a" in
      let port_a, _ = query w in
      let b = ask dns "\x56\x78 b" in
      let port_b, _ = query w in
      Lwt.cancel a;
      if Lwt.state a <> Lwt.Fail Lwt.Canceled then bad "it is not cancelled";
      answers w port_b "\x56\x78 to b";
      says "the other one" b (Some "\x56\x78 to b");
      forgotten w dns [ port_a; port_b ]);
  verdict "a query that is cancelled leaves nothing behind";

  in_world (fun w dns ->
      if not (netvm_leaves w) then bad "the uplink does not stop";
      let a = ask dns "\x12\x34 a" in
      Domains.run_until_idle ();
      says "it" a None;
      forgotten w dns []);
  verdict "a query that cannot be sent leaves nothing behind"

(* A client's packet waits for the address of a name, as in the unikernel. *)
let for_a_client () =
  let in_world case =
    in_world @@ fun w ->
    let dns = D.create ~nameservers:(`Udp, [ (w.config.dns, 53); (w.config.dns2, 53) ])
        (w.router, Dispatcher.send_dns_client_query w.router, w.dns) in
    client_leaves w w.b;
    let serve vif ip =
      Dispatcher.add_client Mtime_clock.elapsed_ns (D.getaddrinfo dns Dns.Rr_map.A) [] ~router:w.router vif ip ()
        ~cleanup_tasks:(Cleanup.create ()) in
    w.b <- client_arrives w.router ~dom:dom_b2 ~ip:b_ip ~mac:mac_b ~gso:true ~serve [ "action=accept dsthost=example.com" ];
    ignore (at_netvm w);
    List.iter (Linux_netfront.send w.b.p)
      (ipv4_frames ~id:77 ~macs:(mac_fcb, mac_b) ~src:b_ip ~dst:there ~proto:17
         (udp ~src:b_ip ~dst:there ~sport:40000 ~dport:1194 "hello"));
    let port, message = query w in
    let leave () = List.length (at_netvm w) in
    case w port message leave;
    if is_query's w port then bad "port %d is still a query's" port;
    in_time () in
  let reply message =
    match Dns.Packet.decode message with
    | Error e -> Format.kasprintf failwith "the query: %a" Dns.Packet.pp_err e
    | Ok q ->
        let known = Dns.Name_rr_map.singleton (fst q.question) Dns.Rr_map.A (300l, Ipaddr.V4.Set.singleton there) in
        fst (Dns.Packet.encode `Udp (Dns.Packet.create q.header q.question (`Answer (known, Dns.Name_rr_map.empty)))) in
  in_world (fun w port message leave ->
      answers w port (reply message);
      if leave () <> 1 then bad "it does not leave");
  verdict "a client's packet leaves once the address of the name in its rule is known";
  in_world (fun w _ _ leave ->
      client_leaves w w.b;
      if leave () <> 0 then bad "it leaves");
  verdict "a client that goes while its packet waits for that address leaves no query behind"

let () =
  Logs.set_level None;
  Mirage_crypto_rng.(set_default_generator (create ~seed:"dns_test" (module Fortuna)));
  transport ();
  for_a_client ();
  Printf.printf "SUMMARY %d passed, %d failed\n" !passes !failures;
  if !failures > 0 then exit 1
