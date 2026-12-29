(* What waits for a client that has posted no receive requests for it
   (mirage-net-xen's Waiting), at the level of one vif over the simulated
   Xen: how much is kept, to the byte; how many requests a frame waits for;
   that the frames go out in order whoever comes first, the client's event
   or the next writer; that one task sends them, and ends with them or with
   the device; what is counted and logged; and what the firewall's line says
   of it (Netstat). The client is Linux's (linux_netfront.ml) and posts as
   many requests as it is told to. *)

module N = Dispatcher.Netif
module P = Linux_netfront
module St = Xen_os.Stats
module Csum = Netif.Csum

let failures = ref 0
let check name ok =
  Printf.printf "%s %s\n%!" (if ok then "PASS" else "FAIL") name;
  if not ok then incr failures

let mac = Macaddr.of_string_exn
let now p = match Lwt.poll p with Some x -> x | None -> failwith "blocked"
let drain = Domains.run_until_idle

let dom_fw = 1 and dom_cl = 2
let held () = !Netif.Totals.waiting
let dropped () = !Netif.Totals.waiting_dropped

(* the log's lines, newest first, and what a line does besides *)
let lines = ref []
let on_line = ref (fun () -> ())
let reporter =
  { Logs.report = fun _ level ~over k msgf ->
      msgf (fun ?header:_ ?tags:_ fmt ->
          Format.kasprintf (fun s -> lines := (level, s) :: !lines; over (); !on_line (); k ()) fmt) }

let count level = List.length (List.filter (fun (l, _) -> l = level) !lines)

let next_vif = ref 0

(* a client that posts no receive request until it is told to, and the
   firewall's backend for it; no listen loop runs *)
let client ?(gso = false) ?(blank = false) ?(mtu = 1500) () =
  let p = P.create ~dom:dom_cl ~level:0 in
  St.current := dom_fw;
  incr next_vif;
  p, now (N.test_back_rings ~peer_takes_csum_blank:blank ~domid:dom_cl ~device_id:!next_vif
            ~frontend_mac:(mac "00:16:3e:5e:6c:14") ~mac:(mac "fe:ff:ff:ff:ff:ff") ~mtu
            ~tx_ring_ref:(Int32.of_int p.P.tx_gref) ~rx_ring_ref:(Int32.of_int p.P.rx_gref)
            ~event_channel:(string_of_int p.P.port) ~peer_accepts_gso_v4:gso ())

(* its requests that nothing has answered yet *)
let posted p = Array.fold_left (fun n r -> if r = None then n else n + 1) 0 p.P.rx_ref

(* [n] requests more, and the event if the firewall asked for one *)
let post p n = P.refill { p with P.level = posted p + n }

(* what it has got since the last time, oldest first *)
let got p =
  P.take p;
  let l = List.rev_map P.bytes_of p.P.got in
  p.P.got <- [];
  l

let told w =
  match Lwt.state w with
  | Lwt.Return (Ok ()) -> "Ok"
  | Lwt.Return (Error `Disconnected) -> "Disconnected"
  | Lwt.Return (Error _) -> "another error"
  | Lwt.Fail e -> Printexc.to_string e
  | Lwt.Sleep -> "waits"

(* the frame [s], announced as [size] bytes *)
let write ?(csum = Csum.none) ?(gso_size = 0) ?size fc s =
  let len = String.length s in
  St.current := dom_fw;
  told (N.write_csum fc ~csum ~gso_size ~size:(Option.value size ~default:len)
          (fun b -> Cstruct.blit_from_string s 0 b 0 len; len))

let frame n c = String.make n c

(* a TCP packet over IPv4, as far as the descriptor's maker looks *)
let tcp n c =
  let b = Bytes.make n c in
  Bytes.set_uint16_be b 12 0x0800;
  Bytes.set_uint8 b 14 0x45; Bytes.set_uint8 b 23 6; Bytes.set_uint8 b (14 + 20 + 12) 0x50;
  Bytes.to_string b

let show l = String.concat " " (List.map (fun s -> Printf.sprintf "%c%d" s.[String.length s - 1] (String.length s)) l)

(* ---- how much ---- *)

let how_much () =
  List.iter (fun (what, size, len, n, kept, each) ->
      let _, fc = client () in
      let h = held () and d = dropped () in
      let all_ok = List.for_all (fun _ -> write fc ~size (frame len 'x') = "Ok") (List.init n Fun.id) in
      check (Printf.sprintf "%s: %d of %d kept, %d bytes, %d dropped, and no writer hears of it"
               what kept n (held () - h) (dropped () - d))
        (all_ok && held () - h = kept * each && dropped () - d = n - kept);
      N.test_close fc)
    [ ("one client's 1 MB, to the last byte", 768, 768, 1100, 1024, 1024);
      ("a frame of a page", 4096, 4096, 300, 240, 4096 + 256);
      ("a frame of more takes whole pages", 5000, 5000, 150, 124, 8192 + 256);
      ("a frame takes what its writer announced", 1514, 60, 1, 1, 1514 + 256) ];
  (* what the other clients hold, set by hand *)
  let before = held () in
  List.iter (fun (left, kept) ->
      Netif.Totals.waiting := 4 * 1024 * 1024 - left;
      let _, fc = client () in
      let d = dropped () in
      let all_ok = List.for_all (fun _ -> write fc (frame 768 'x') = "Ok") (List.init 300 Fun.id) in
      check (Printf.sprintf "4 MB for all, %d bytes of them left: %d of 300 frames that take 1,024 are kept" left kept)
        (all_ok && 300 - (dropped () - d) = kept);
      N.test_close fc)
    (* half of what is left, and two frames of 64 KB in any case *)
    [ (399 * 1024, 200); (399 * 1024 - 1, 199); (0, 136); (-1024 * 1024, 136) ];
  (* and one whose requests are there does not have to wait *)
  Netif.Totals.waiting := 4 * 1024 * 1024;
  let p, fc = client ~mtu:9000 () in
  let d = dropped () in
  post p 3;
  let ok = List.for_all (fun f -> write fc f = "Ok") [ frame 5000 'a'; frame 60 'b' ] in
  drain ();
  check "4 MB for all, none of them left: frames whose requests are there go out"
    (ok && dropped () = d && got p = [ frame 5000 'a'; frame 60 'b' ]);
  Netif.Totals.waiting := before

(* ---- how many requests ---- *)

let how_many () =
  List.iter (fun (gso, mtu, size, need) ->
      let f = tcp size 'f' in
      let what = Printf.sprintf "a frame of %d bytes%s" size (if gso then ", to a client that takes GSO frames" else "") in
      let h = held () in
      let p, fc = client ~gso ~mtu () in
      post p need;
      let ok = write fc f = "Ok" && held () = h in
      drain ();
      check (Printf.sprintf "%s goes out at once with %d posted" what need)
        (ok && got p = [ f ] && posted p = 0 && p.P.linux_errors = []);
      let p, fc = client ~gso ~mtu () in
      post p (need - 1);
      let waits = write fc f = "Ok" && held () > h in
      drain ();
      let none = got p = [] && posted p = need - 1 in
      post p 1;
      drain ();
      check (Printf.sprintf "%s waits with %d posted, and goes out with one more" what (need - 1))
        (waits && none && got p = [ f ] && posted p = 0 && held () = h && p.P.linux_errors = []))
    [ (false, 1500, 60, 1); (false, 9000, 4096, 1); (false, 9000, 4097, 2); (false, 9000, 9014, 3);
      (true, 1500, 1514, 1); (true, 1500, 1515, 2); (true, 1500, 5000, 3); (true, 1500, 65226, 17) ];
  (* one request at a time for four frames that need 1, 3, 1 and 2 *)
  let p, fc = client ~gso:true () in
  let frames = [ tcp 60 'a'; tcp 5000 'b'; tcp 1514 'c'; tcp 3000 'd' ] in
  let ok = List.for_all (fun f -> write fc f = "Ok") frames in
  let all = ref [] in
  let after = List.init 7 (fun _ -> post p 1; drain (); all := !all @ got p; List.length !all) in
  check (Printf.sprintf "one request at a time: frames that need 1, 3, 1 and 2 have come after 1, 4, 5 and 7 (%s)"
           (String.concat " " (List.map string_of_int after)))
    (ok && after = [ 1; 1; 1; 2; 3; 3; 4 ] && !all = frames && p.P.linux_errors = [])

(* ---- in which order ---- *)

let in_order () =
  (* the client has posted what the first needs, and more; the event is on
     its way, and the next writers come before it: the first of them sends
     what waits, then its own *)
  let p, fc = client ~gso:true () in
  let frames = [ frame 60 'a'; frame 60 'b'; tcp 5000 'c'; frame 1514 'd' ] in
  let ok1 = write fc (List.hd frames) = "Ok" in
  post p 100;
  let ok2 = List.for_all (fun f -> write fc f = "Ok") (List.tl frames) in
  let l = got p in
  drain ();
  check (Printf.sprintf "requests posted while a frame waits: the next writer sends it, then its own frame, before the event (%s)" (show l))
    (ok1 && ok2 && l = frames && got p = []);
  (* what they are enough for goes, and the writer's own frame waits behind the rest *)
  let p, fc = client () in
  let ok1 = List.for_all (fun c -> write fc (frame 60 c) = "Ok") [ 'a'; 'b'; 'c' ] in
  post p 2;
  let ok2 = write fc (frame 60 'd') = "Ok" in
  let l = got p in
  post p 2;
  drain ();
  let l' = got p in
  check (Printf.sprintf "requests for two of three that wait: the next writer sends the two (%s), its own frame goes behind the third (%s)"
           (show l) (show l'))
    (ok1 && ok2 && l = [ frame 60 'a'; frame 60 'b' ] && l' = [ frame 60 'c'; frame 60 'd' ]);
  (* the client posts them while the first frame that waits is being made *)
  let p, fc = client () in
  let h = held () in
  St.current := dom_fw;
  let first = told (N.write fc ~size:60 (fun b ->
      post p 10; St.current := dom_fw; Cstruct.memset b (Char.code 'a'); 60)) in
  drain ();
  let frames = List.init 50 (fun i -> frame (100 + i) 'b') in (* nine find a request, and the others wait *)
  let ok = List.for_all (fun f -> write fc f = "Ok") frames in
  post p 100;
  drain ();
  let l = got p in
  check (Printf.sprintf "requests posted while the first frame is made: that one and the next fifty arrive (%d), and nothing is left waiting"
           (List.length l))
    (first = "Ok" && ok && l = frame 60 'a' :: frames && held () = h)

(* ---- what the writer makes of it ---- *)

let as_made () =
  let p, fc = client () in
  let first = write fc (frame 60 'a') in
  let h = held () in
  St.current := dom_fw;
  let raises = told (N.write fc ~size:60 (fun _ -> failwith "no such frame")) in
  let too_long = told (N.write fc ~size:60 (fun _ -> 61)) in
  let nothing = told (N.write fc ~size:60 (fun _ -> 0)) in
  check (Printf.sprintf "a frame that its writer cannot make is his fault (%s; %s), one of no bytes is none (%s); none of them waits"
           raises too_long nothing)
    (first = "Ok" && raises = "Failure(\"no such frame\")" && too_long = "Failure(\"length exceeds total size\")"
     && nothing = "Ok" && held () = h);
  (* what malloc gives back has been used before *)
  let used = Array.init 64 (fun _ -> let b = Cstruct.create_unsafe 1000 in Cstruct.memset b 0xff; b) in
  ignore (Sys.opaque_identity used);
  Array.fill used 0 64 Cstruct.empty;
  Gc.full_major ();
  let zero = ref true in
  let ok = List.for_all (fun _ ->
      St.current := dom_fw;
      told (N.write fc ~size:1000 (fun b ->
          zero := !zero && Cstruct.to_string b = String.make 1000 '\000'; Cstruct.memset b (Char.code 'z'); 1000)) = "Ok")
      (List.init 32 Fun.id) in
  check "a writer is given zeroes to write in" (ok && !zero);
  post p 33;
  drain ();
  check "and what waited has taken a request a frame, no more" (List.length (got p) = 33 && posted p = 0)

(* ---- the flags ---- *)

let flags () =
  List.iter (fun (what, n, gso_size) ->
      List.iter (fun (csum, name, on_ring) ->
          let p, fc = client ~gso:true ~blank:true () in
          let first = write fc (frame 60 'a') in
          let ok = write ~csum ~gso_size fc (tcp n 'b') in
          post p 100;
          drain ();
          P.take p;
          match p.P.got with
          | [ b; _ ] ->
            check (Printf.sprintf "%s that has waited: checksum %s (flags %d), segments of %d" what name
                     (P.first_flags b land 3) (P.gso_of b))
              (first = "Ok" && ok = "Ok" && P.first_flags b land 3 = on_ring && P.gso_of b = gso_size)
          | l -> check (Printf.sprintf "%s that has waited: %d frames arrive" what (List.length l)) false)
        [ (Csum.validated, "validated", 1); (Csum.blank, "blank", 3) ])
    [ ("a short frame", 1000, 0); ("an aggregated frame of a page", 3000, 1400);
      ("an aggregated frame of several", 20000, 1300) ]

(* ---- who sends them ---- *)

(* those who wait for an event of this client *)
let waits fc = Xen_os.Activations.waiting (int_of_string (snd (N.test_rings fc)))

let who_sends () =
  let p, fc = client () in
  let at_first = waits fc in
  let episode n =
    let ok = List.for_all (fun _ -> write fc (frame 60 'a') = "Ok") (List.init n Fun.id) in
    let one = waits fc in
    post p (n - 1); drain ();
    let still = waits fc in
    post p 1; drain ();
    ok && one = 1 && still = 1 && waits fc = 0 && List.length (got p) = n in
  let episodes = List.map episode [ 2; 100; 3 ] in
  check "one task waits for the client's requests while frames wait, and none after they are sent, each time"
    (at_first = 0 && List.for_all Fun.id episodes);
  (* a writer sends what waited while the task still waits for the event *)
  let after_a_writer more =
    let ok = write fc (frame 60 'a') = "Ok" in
    post p 2;
    let ok = write fc (frame 60 'b') = "Ok" && ok in
    let l = got p in
    ok && l = [ frame 60 'a'; frame 60 'b' ] && waits fc = 1 && more () in
  check "a writer that sends what waited leaves the task waiting, and it is the one for the next frame that waits"
    (after_a_writer (fun () ->
         let ok = write fc (frame 60 'c') = "Ok" && waits fc = 1 in
         drain ();
         let ok = ok && waits fc = 1 && got p = [] in
         post p 1; drain ();
         ok && got p = [ frame 60 'c' ] && waits fc = 0));
  check "or ends at the event if nothing waits by then"
    (after_a_writer (fun () -> drain (); waits fc = 0 && got p = []));
  let rec times n = n = 0 || episode 1 && times (n - 1) in
  let words n = let ok = times n in Gc.full_major (); if ok then Obj.reachable_words (Obj.repr fc) else max_int in
  let w0 = words 100 in
  let more = words 1000 - w0 in
  check (Printf.sprintf "a thousand times more leave nothing behind (%d words)" more) (abs more < 1000);
  let _ = List.init 10 (fun _ -> write fc (frame 60 'a')) in
  let one = waits fc in
  N.test_close fc;
  drain ();
  check "nor does anybody wait after the device is closed" (one = 1 && waits fc = 0);
  (* the copies of what waited go together, 16 frames a hypercall *)
  let p, fc = client () in
  let _ = List.init 20 (fun _ -> write fc (frame 60 'a')) in
  let calls () = St.per_dom.(dom_fw).St.gnt_copy_calls in
  post p 256;
  let c = calls () in
  drain ();
  check (Printf.sprintf "twenty frames that waited: two hypercalls (%d)" (calls () - c))
    (calls () - c = 2 && List.length (got p) = 20);
  let c = calls () in
  let _ = write fc (frame 60 'b') in
  drain ();
  check "and a frame after them goes at once again" (calls () - c = 1 && got p = [ frame 60 'b' ])

(* ---- what is counted, and what is said ---- *)

let counted () =
  let p, fc = client ~gso:true () in
  let frames = [ frame 60 'a'; tcp 3000 'b'; tcp 20000 'c' ] in
  let t = Netif.Totals.backends in
  let f0 = t.tx_frames and b0 = t.tx_bytes in
  let ok = List.for_all (fun f -> write fc f = "Ok") frames in
  let none = t.tx_frames = f0 && t.tx_bytes = b0 in
  post p 100;
  drain ();
  let s = N.get_stats_counters fc in
  check (Printf.sprintf "frames that waited are counted when they are sent: %d, %d bytes; the device's own: %ld, %Ld"
           (t.tx_frames - f0) (t.tx_bytes - b0) s.Mirage_net.tx_pkts s.Mirage_net.tx_bytes)
    (ok && none && got p = frames && t.tx_frames - f0 = 3 && t.tx_bytes - b0 = 23060
     && s.Mirage_net.tx_pkts = 3l && s.Mirage_net.tx_bytes = 23060L);
  (* 834 frames of 1,000 bytes find room *)
  let _, fc = client () in
  lines := [];
  let ok = List.for_all (fun _ -> write fc (frame 1000 'x') = "Ok") (List.init (834 + 1583) Fun.id) in
  let want n = Logs.Info, Printf.sprintf "[Backend-TX] dom:%d/vif:%d does not take its frames fast enough: %d dropped" dom_cl !next_vif n in
  check (Printf.sprintf "a client that drops 1,583 frames is named for the first, the tenth, the hundredth and the thousandth (%d lines)"
           (List.length !lines))
    (ok && List.rev !lines = List.map want [ 1; 10; 100; 1000 ]);
  N.test_close fc;
  let at ~waiting ~dropped ~memory now =
    Netif.Totals.waiting := waiting;
    Netif.Totals.waiting_dropped := dropped;
    Memory_pressure.critical_drops := memory;
    Netstat.take ~now in
  let prev = at ~waiting:5000 ~dropped:10 ~memory:100 0L in
  let cur = at ~waiting:1500 ~dropped:17 ~memory:103 60_000_000_000L in
  Netif.Totals.waiting := 0;
  let l = Netstat.line ~prev ~cur ~nat:(4, 5, 6) in
  let want = "icmp=6; client-queues=2KB dropped=7; memory-drops=3" in
  check (Printf.sprintf "[net]: what waits now, what was dropped since the last line (…%s)"
           (String.sub l (String.length l - String.length want) (String.length want)))
    (String.ends_with ~suffix:want l)

(* ---- when it goes wrong ---- *)

let goes_wrong () =
  let break p =
    St.current := dom_cl;
    for _ = 1 to 600 do ignore (Ring.Rpc.Front.next_req_id p.P.rx) done;
    Ring.Rpc.Front.push_requests p.P.rx in
  (* the client breaks the ring protocol while frames wait for it *)
  let p, fc = client () in
  let h = held () in
  let switch = N.test_teardown_switch fc in
  let teardowns = ref 0 in
  Lwt_switch.add_hook (Some switch) (fun () -> incr teardowns; Lwt.return_unit);
  let ok = write fc (frame 60 'a') = "Ok" && held () > h in
  lines := [];
  break p;
  Xen_os.Eventchn.notify () p.P.port;
  drain ();
  check (Printf.sprintf "a ring that breaks while a frame waits: the device closed, torn down once (%d), logged once (%d), nothing held"
           !teardowns (count Logs.Error))
    (ok && N.test_closed fc && !teardowns = 1 && count Logs.Error = 1 && held () = h && waits fc = 0
     && write fc (frame 60 'b') = "Disconnected");
  (* and while none does: the next writer finds it *)
  let p, fc = client () in
  lines := [];
  break p;
  let first = write fc (frame 60 'a') in
  check (Printf.sprintf "a ring that breaks while nothing waits: the next writer is told (%s), the device closed and that logged once (%d)"
           first (count Logs.Error))
    (first = "Disconnected" && N.test_closed fc && count Logs.Error = 1 && held () = h);
  (* something else raises while they are sent: here the log, for a copy
     that fails *)
  let p, fc = client () in
  let _ = List.init 3 (fun _ -> write fc (frame 60 'a')) in
  post p 1;
  (match p.P.rx_ref with
   | r -> Array.iter (function Some (g, _) -> St.fail_gref := g | None -> ()) r);
  lines := [];
  on_line := (fun () -> on_line := (fun () -> ()); failwith "the log");
  drain ();
  St.fail_gref := -1;
  let left = held () - h and line = List.hd !lines in
  check (Printf.sprintf "a failure while they are sent: nothing is held (%d), and it is said (%s)" left (snd line))
    (left = 0 && waits fc = 0 && fst line = Logs.Error && String.ends_with ~suffix:"Failure(\"the log\")" (snd line));
  let ok = write fc (frame 70 'b') = "Ok" in
  post p 2;
  drain ();
  let l = List.filter (( <> ) "") (got p) in (* the copy that failed: an error, no bytes *)
  check (Printf.sprintf "and the next frames go out (%s)" (show l)) (ok && l = [ frame 70 'b' ] && held () = h);
  (* the frames of a device that is closed are let go of, whoever still
     holds the device *)
  let _, fc = client () in
  let buffers = Weak.create 10 in
  for i = 0 to 9 do
    St.current := dom_fw;
    ignore (N.write fc ~size:1000 (fun b -> Weak.set buffers i (Some b.Cstruct.buffer); 1000))
  done;
  Gc.full_major ();
  let count () = List.length (List.filter (Weak.check buffers) (List.init 10 Fun.id)) in
  let waiting = count () in
  N.test_close fc;
  let at_once = held () = h in
  let late = write fc (frame 60 'b') in
  check (Printf.sprintf "a device that is closed: what waited is let go of at once, and the next writer is told (%s)" late)
    (at_once && late = "Disconnected" && held () = h);
  drain ();
  Gc.full_major ();
  check (Printf.sprintf "and it keeps none of its frames in memory (%d of %d)" (count ()) waiting)
    (waiting = 10 && count () = 0 && N.test_closed fc)

let () =
  Logs.set_level (Some Logs.Info);
  Logs.set_reporter reporter;
  how_much ();
  how_many ();
  in_order ();
  as_made ();
  flags ();
  who_sends ();
  counted ();
  goes_wrong ();
  exit (if !failures = 0 then 0 else 1)
