(* A client qube's vif over its life: the client closes it and comes back,
   breaks its ring, goes away, is taken away by dom0. The firewall's dispatcher and mirage-net-xen's
   netback over the simulated Xen and xenstore, with minutes of simulated
   time. What a vif that is served anew costs, and what is left of the time
   before. *)

open World
module Xs = Xen_os.Xs
module St = Xen_os.Stats

let idle = Domains.run_until_idle
let pass = Sim_time.pass ~idle

(* the tests' own requests to xenstored: waited for *)
let now p = while Lwt.is_sleeping p do idle () done; Linux_netfront.now p
let xs_read path = now (Xs.read None path)
let xs_write dir = List.iter (fun (k, v) -> Xs.writes (dir ^ "/" ^ k) v)

let time () = Int64.to_float !Sim_time.now /. 1e9

let router =
  let config = { Dao.from_cmdline = true; netvm_ip; our_ip = fw_ip; dns = ip "10.139.1.1"; dns2 = ip "10.139.1.2" } in
  Nat_table.seed_hash 0x2545f491;
  Dispatcher.create ~client_gso:false ~config ~clients:(Linux_netfront.now (Client_eth.create config))
    ~nat:(My_nat.create ~max_entries:5000) ~uplink:None

let own dom = Printf.sprintf "/local/domain/%d/device/vif/0" dom
let state dir = match xs_read (dir ^ "/state") with s -> s | exception _ -> "-"
let set_state dom s = St.current := dom_fw; xs_write (own dom) [ ("state", s) ]; idle ()

(* the times at which the firewall offered a client its device (InitWait) *)
let served = Hashtbl.create 4
(* whose vif the firewall no longer serves, and whether it said that dom0 had
   made another in its place *)
let ended : (int, bool) Hashtbl.t = Hashtbl.create 4
let times dom = List.rev (Option.value ~default:[] (Hashtbl.find_opt served dom))
let () =
  Xs.on_write := (fun path v ->
      if v = "2" then
        Scanf.ksscanf path (fun _ _ -> ()) "backend/vif/%d/0/state%!"
          (fun dom -> Hashtbl.replace served dom (time () :: Option.value ~default:[] (Hashtbl.find_opt served dom))))

let netfronts : (int, Linux_netfront.t) Hashtbl.t = Hashtbl.create 4

(* A client's netfront makes new rings and says so. [broken]: the producer
   index of its transmit ring is far beyond what a ring holds. *)
let connects ?(broken = false) ?(state = "4") dom =
  let p = Linux_netfront.create ~dom ~level:256 in
  Hashtbl.replace netfronts dom p;
  if broken then
    Cstruct.LE.set_uint32 (Io_page.to_cstruct (Option.get (Xen_os.Xen.granted p.Linux_netfront.tx_gref))) 0 0x40000000l;
  St.current := dom_fw;
  xs_write (own dom)
    [ ("tx-ring-ref", string_of_int p.tx_gref); ("rx-ring-ref", string_of_int p.rx_gref);
      ("event-channel", string_of_int p.port); ("state", state) ];
  idle ()

(* dom0 makes the vif, and the firewall finds it *)
let attached dom =
  Hashtbl.remove served dom;
  Hashtbl.remove ended dom;
  St.current := dom_fw;
  xs_write (client_back dom) [ ("frontend", own dom); ("frontend-id", string_of_int dom); ("online", "1"); ("state", "1") ];
  xs_write (own dom)
    [ ("backend", client_back dom); ("backend-id", string_of_int dom_fw); ("mac", Printf.sprintf "00:16:3e:5e:6c:%02x" dom);
      ("request-rx-copy", "1"); ("feature-rx-notify", "1"); ("feature-sg", "1"); ("state", "1") ];
  let cleanup_tasks = Cleanup.create () in
  Lwt.async (fun () ->
      Lwt.map (Hashtbl.replace ended dom)
        (Dispatcher.add_client Mirage_mtime.elapsed_ns (fun _ -> Lwt.return (Error (`Msg "no dns"))) [] ~router
           { Dao.ClientVif.domid = dom; device_id = 0 } (Ipaddr.V4.of_int32 (Int32.of_int (0x0a890000 + dom))) () ~cleanup_tasks));
  idle ();
  cleanup_tasks

let gone dom cleanup_tasks =
  St.current := dom_fw;
  now (Xs.rm None (own dom));
  idle ();
  now (Xs.rm None (client_back dom));
  Cleanup.cleanup cleanup_tasks;
  idle ()

(* dom0 takes the vif away, as libxl_device.c does it: online is 0 and a backend
   that is not Closed is asked to close, in one step; Closed is waited for, 10 s
   long, and then the end of the backend's directory, 10 s again. When Closed
   does not come the client's directory is removed and all of it done once more.
   It fails if the directory goes before Closed has been seen. [late]: it looks
   only after the firewall has done something. What came of it, and when. *)
let taken_away ~late ?(meanwhile = ignore) dom =
  let back = client_back dom and began = time () in
  let within limit over =
    let since = time () in
    let rec wait () = over () || (time () -. since < limit && (pass 0.1; wait ())) in
    wait () in
  let rec attempt ~force =
    if force then now (Xs.rm None (own dom));
    let was = state back in
    if was = "-" then "there was none"
    else begin
      Hashtbl.replace Xs.store (back ^ "/online") "0";
      if was <> "6" then Hashtbl.replace Xs.store (back ^ "/state") "5";
      Xs.something_changed ();
      if late then idle ();
      let seen = ref (state back) in
      idle ();
      if not force then meanwhile ();
      if not (within 10. (fun () -> if !seen <> "6" && !seen <> "-" then seen := state back; !seen = "6" || !seen = "-")) then
        if force then "it does not close" else attempt ~force:true
      else if !seen = "-" then "the directory went before it was Closed"
      else if within 10. (fun () -> state back = "-") then if force then "done by force" else "done"
      else "the directory stays"
    end in
  let result = attempt ~force:false in
  (result, time () -. began)

(* what the firewall holds: waits in xenstore, mapped rings, event channels,
   timers *)
let holds () = (!Xs.waits, !St.mapped, !St.bound, Sim_time.sleeping ())
let show (w, m, b, s) = Printf.sprintf "%d watches, %d mapped pages, %d event channels, %d timers" w m b s

let gaps l = match l with [] -> [] | first :: rest -> List.rev (fst (List.fold_left (fun (a, b) t -> (t -. b :: a, t)) ([], first) rest))
let near a b = abs_float (a -. b) < 0.15
let secs l = String.concat " " (List.map (Printf.sprintf "%.1f") l)

let run name =
  let nothing = holds () in
  let connected dom = state (client_back dom) = "4" in
  (* It breaks its ring, and its frontend says Initialised all the time: it
     need not do anything for the next round. *)
  let c = attached 7 in
  connects ~broken:true ~state:"3" 7;
  pass 2.;
  let early = holds () in
  (* ten minutes, or until it is plain that nothing holds it back *)
  let rec wait_for_it n = if n > 0 && List.length (times 7) < 100 then (pass 10.; wait_for_it (n - 1)) in
  wait_for_it 60;
  let g = gaps (times 7) in
  let rec as_said pause = function [] -> true | x :: l -> near x pause && as_said (min 60. (2. *. pause)) l in
  check (Printf.sprintf "%s: a client that breaks its ring over and over is served after 1 s, 2 s, 4 s and so on up to 60 s (%d times in 10 minutes: %s)"
           name (List.length g + 1) (secs (List.filteri (fun i _ -> i < 9) g)))
    (List.length g >= 14 && List.length g <= 16 && as_said 1. g);
  let late = holds () in
  check (Printf.sprintf "%s: and leaves nothing behind each time (%s; at first %s)" name (show late) (show early))
    (late = early);
  gone 7 c;
  pass 0.2;
  let n = List.length (times 7) in
  let left = holds () in
  pass 200.;
  check (Printf.sprintf "%s: it goes away while it waits: that ends at once (%s; before it came %s)" name (show left) (show nothing))
    (left = nothing && List.length (times 7) = n);
  (* Another domain with the same number, or the same one attached anew *)
  let c = attached 7 in
  connects 7;
  check (name ^ ": a vif that is made anew is served at once") (connected 7);
  pass 300.;
  (* It has worked for a while *)
  let working = holds () in
  let closes_and_returns dom ~broken =
    set_state dom "5"; set_state dom "6"; set_state dom "1";
    pass 0.15;
    let offered = state (client_back dom) = "2" in
    connects ~broken dom;
    offered in
  let returns = List.init 5 (fun _ -> closes_and_returns 7 ~broken:false && connected 7) in
  check (Printf.sprintf "%s: a client that closes its device and comes back is served at once, five times (%s; before %s)"
           name (show (holds ())) (show working))
    (List.for_all Fun.id returns && holds () = working);
  let until_offered () =
    let since = time () in
    let rec wait n = if state (client_back 7) <> "2" && n < 2000 then (pass 0.05; wait (n + 1)) in
    wait 0;
    time () -. since in
  let waits () = set_state 7 "5"; set_state 7 "6"; set_state 7 "1"; let t = until_offered () in connects 7; t in
  let more = List.init 8 (fun _ -> waits ()) in
  check (Printf.sprintf "%s: one that goes on like that waits longer each time (%s)" name (secs more))
    (List.for_all2 near more [ 1.; 2.; 4.; 8.; 16.; 32.; 60.; 60. ] && connected 7);
  pass 61.;
  let after = waits () in
  check (Printf.sprintf "%s: and after a minute of work it is served at once again (%.1f)" name after) (near after 0.1 && connected 7);
  check (Printf.sprintf "%s: and that leaves nothing behind (%s)" name (show (holds ()))) (holds () = working);
  pass 61.;
  (* It breaks its ring while connected, and resets as it is told to *)
  let breaks_and_resets () =
    ignore (closes_and_returns 7 ~broken:true);
    waits () in
  let first = breaks_and_resets () in
  let second = breaks_and_resets () in
  let third = breaks_and_resets () in
  pass 61.;
  let after = breaks_and_resets () in
  check (Printf.sprintf "%s: one that breaks its ring between proper closes waits longer each time too, and after a minute of work 1 s again (%s)"
           name (secs [ first; second; third; after ]))
    (near first 1. && near second 2. && near third 4. && near after 1. && connected 7);
  check (Printf.sprintf "%s: and that leaves nothing behind (%s)" name (show (holds ()))) (holds () = working);
  (* It breaks its ring and does not notice *)
  ignore (closes_and_returns 7 ~broken:true);
  let n = List.length (times 7) in
  pass 100.;
  let ignored = List.length (times 7) = n in
  set_state 7 "6"; set_state 7 "1";
  pass 0.2;
  connects 7;
  check (name ^ ": one that stays Connected on its broken ring is served once it has reset") (ignored && connected 7 && List.length (times 7) = n + 1);
  gone 7 c;
  pass 0.2;
  check (Printf.sprintf "%s: nothing is left of it (%s)" name (show (holds ()))) (holds () = nothing)

let removals name =
  let nothing = holds () in
  let broken state () = connects ~broken:true ~state 7 in
  let closes () = set_state 7 "5"; set_state 7 "6" in
  let worked_and_closed () = connects 7; pass 5.; closes () in
  (* ring references that are none *)
  let says_nonsense () = xs_write (own 7) [ ("tx-ring-ref", "x"); ("rx-ring-ref", "y"); ("event-channel", "77"); ("state", "3") ]; idle () in
  let rec times_over n f = if n > 0 then (f (); times_over (n - 1) f) in
  let try_to_connect () = connects ~state:"3" 7 in
  List.iter (fun (what, after, start, meanwhile) ->
      let one ~late =
        let c = attached 7 in
        start ();
        pass after;
        let n = List.length (times 7) in
        let result, took = taken_away ~late ~meanwhile 7 in
        (* and it tries to get in *)
        try_to_connect ();
        pass 100.;
        let again = List.length (times 7) - n and ended = Hashtbl.find_opt ended 7 and there = state (client_back 7) in
        gone 7 c;
        pass 0.2;
        let left = holds () in
        (Printf.sprintf "%s after %.1f s%s%s%s%s" result took
           (if again > 0 then Printf.sprintf ", offered %d times more" again else "")
           (if ended <> Some false then ", still served" else "")
           (if there <> "-" then ", and there it is again" else "")
           (if left <> nothing then ", left: " ^ show left else ""),
         result = "done" && took < 8. && again = 0 && ended = Some false && there = "-" && left = nothing) in
      let early = one ~late:false in
      let late = one ~late:true in
      check (Printf.sprintf "%s: dom0 takes the vif away from a client %s: %s; %s" name what (fst early) (fst late)) (snd early && snd late))
    ([ ("that works", 5., (fun () -> connects 7), closes);
       ("that works and does not close its device", 5., (fun () -> connects 7), ignore);
       ("whose device is closed", 5., worked_and_closed, ignore);
       ("that has closed its device for the tenth time", 5., (fun () -> times_over 10 (fun () -> connects 7; closes (); set_state 7 "1"; pass 100.; worked_and_closed ())), ignore);
       ("that has not started its device", 5., ignore, ignore);
       ("that is starting its device", 5., (fun () -> worked_and_closed (); pass 1.; set_state 7 "1"), try_to_connect);
       ("that stays Connected on its broken ring", 5., broken "4", ignore);
       ("that stays Connected on its broken ring and mends it then", 5., broken "4", try_to_connect);
       ("that says it has rings and names none", 30., says_nonsense, ignore);
       ("that comes back and names no rings", 3., (fun () -> worked_and_closed (); pass 1.; says_nonsense ()), ignore);
       ("that came back a minute ago and names no rings", 60., (fun () -> worked_and_closed (); pass 1.; says_nonsense ()), ignore);
       ("that has removed its own state", 5., (fun () -> worked_and_closed (); pass 5.; now (Xs.rm None (own 7 ^ "/state"))), ignore);
       ("that has removed its own directory", 5., (fun () -> connects 7; pass 5.; now (Xs.rm None (own 7))), ignore) ]
     @ List.concat_map (fun s ->
         [ ("whose frontend starts at " ^ s, 5., (fun () -> set_state 7 s), ignore);
           ("whose device is closed and says " ^ s, 5., (fun () -> worked_and_closed (); pass 5.; set_state 7 s), ignore);
           ("that waits for having broken its ring and says " ^ s, 0.05, (fun () -> broken "3" (); pass 30.; set_state 7 s), ignore);
           ("that has waited for having broken its ring and says " ^ s, 100., (fun () -> broken "3" (); pass 2.; set_state 7 s), ignore) ])
         [ "5"; "2"; "7"; "junk" ]
     @ List.map (fun after ->
         (Printf.sprintf "%g s after it broke its ring for the first time" after, after, broken "3", try_to_connect))
         [ 0.05; 0.5; 2.; 20.; 40.; 130.; 200. ])

(* What a client does at its start, and what goes wrong there *)
let starts name =
  let nothing = holds () in
  let offered () = state (client_back 7) = "2" and connected () = state (client_back 7) = "4" in
  let cycle () = set_state 7 "5"; set_state 7 "6"; set_state 7 "1" in
  let c = attached 7 in
  (* Windows' closes its device before it connects, once or twice *)
  let at_once = List.init 5 (fun _ -> cycle (); offered ()) in
  connects 7;
  check (name ^ ": a client that closes its device five times before it connects is offered it again at once") (List.for_all Fun.id at_once && connected ());
  gone 7 c;
  pass 0.2;
  let c = attached 7 in
  let rec nothing_else n = if n > 0 then (if offered () then cycle (); pass 0.05; nothing_else (n - 1)) in
  nothing_else 2400;
  let n = List.length (times 7) in
  pass 61.;
  connects 7;
  check (Printf.sprintf "%s: one that does nothing else is held up (offered %d times in two minutes), and served when it goes on" name n) (n <= 60 && connected ());
  (* It has been reset, and starts without having closed anything *)
  pass 5.;
  set_state 7 "1";
  pass 0.15;
  let again = offered () in
  connects 7;
  check (name ^ ": one that starts anew without closing its device first is served again") (again && connected ());
  (* It is at Initialising again when we come to answer its close: a Closed
     now, and it would close its device for good *)
  let said = ref [] and reads = ref 0 in
  let on_write = !Xs.on_write in
  Xs.on_write := (fun path v -> if path = client_back 7 ^ "/state" then said := v :: !said; on_write path v);
  Xs.on_read := (fun path ->
      if path = own 7 ^ "/state" && Hashtbl.find_opt Xs.store path = Some "6" then begin
        incr reads;
        if !reads = 2 then (Hashtbl.replace Xs.store path "1"; Xs.something_changed ())
      end);
  set_state 7 "6";
  pass 0.15;
  Xs.on_read := ignore;
  Xs.on_write := on_write;
  connects 7;
  check (Printf.sprintf "%s: one that has started again before we answered its close hears of no Closed any more (%s)" name (String.concat " " (List.rev !said)))
    (!reads = 2 && !said = [ "2" ] && connected ());
  gone 7 c;
  pass 0.2;
  check (Printf.sprintf "%s: nothing is left of it (%s)" name (show (holds ()))) (holds () = nothing);
  (* xenstored refuses what we write, as at the end of our quota *)
  let refused_until t = Xs.refuse_write := (fun () -> time () < t) in
  refused_until (time () +. 10.);
  let c = attached 7 in
  let began = time () in
  pass 20.;
  let first = List.map (fun t -> t -. began) (times 7) in
  connects 7;
  check (Printf.sprintf "%s: a client that xenstored would not have served for 10 s is served after that (%s s)" name (secs first))
    (match first with [ t ] -> near t 15. && connected () | _ -> false);
  pass 61.;
  refused_until (time () +. 10.);
  cycle ();
  pass 20.;
  Xs.refuse_write := (fun () -> false);
  let again = offered () in
  connects 7;
  check (name ^ ": and so is one that closed its device and came back in such a time") (again && connected ());
  (* dom0 has given up on a removal, or makes the next vif in no time: it is
     there before the last one's directory has gone *)
  xs_write (client_back 7) [ ("online", "0"); ("state", "5") ];
  idle ();
  set_state 7 "5"; set_state 7 "6";
  let closed = state (client_back 7) = "6" in
  pass 0.5;
  xs_write (client_back 7) [ ("online", "1"); ("state", "1") ];
  set_state 7 "1";
  pass 10.;
  check (name ^ ": a vif that dom0 makes again before the last one's directory has gone stays, and the caller is told")
    (closed && state (client_back 7) = "1" && Hashtbl.find_opt ended 7 = Some true);
  gone 7 c;
  pass 0.2;
  check (Printf.sprintf "%s: nothing is left of that (%s)" name (show (holds ()))) (holds () = nothing)

(* A client whose driver stays connected when our end closes, as Windows' does.
   Our end closes for a reason of our own here, xenstored refuses us the look at
   the frontend: the client has broken nothing and knows of nothing. It is served
   again, over the rings that it has, and their indexes are not 0 by then. *)
let stays name =
  let nothing = holds () in
  let c = attached 7 in
  connects 7;
  pass 1.;
  let working = holds () in
  let p = Hashtbl.find netfronts 7 in
  let mac = "\x00\x16\x3e\x5e\x6c\x07" in
  let who_has_the_gateway =
    "\xff\xff\xff\xff\xff\xff" ^ mac ^ "\x08\x06\x00\x01\x08\x00\x06\x04\x00\x01" ^ mac ^ "\x0a\x89\x00\x07"
    ^ "\x00\x00\x00\x00\x00\x00" ^ Ipaddr.V4.to_octets fw_ip in
  (* more of them than a ring has slots, each question one slot of the transmit
     ring and each answer one of the other *)
  let answers () =
    let before = List.length p.got in
    (try
       for _ = 1 to 300 do
         Linux_netfront.set_dom 7;
         Linux_netfront.send p who_has_the_gateway;
         idle ();
         Linux_netfront.take p;
         Linux_netfront.refill p
       done
     with Failure _ -> ());
    St.current := dom_fw;
    List.length p.got - before in
  let first = answers () in
  let n = List.length (times 7) in
  let left = ref 1 in
  Xs.refuse_read := (fun () -> decr left; !left = 0);
  set_state 7 "4";
  let closed = state (client_back 7) in
  Xs.refuse_read := (fun () -> false);
  pass 1.;
  let again = answers () in
  check (Printf.sprintf "%s: a client that stays connected when our end closes is served again over the rings it has (%d answers of 300, then %s, and %d of 300)"
           name first closed again)
    (first = 300 && closed = "6" && again = 300 && List.length (times 7) = n + 1 && state (client_back 7) = "4"
     && p.tx_errors = [] && p.linux_errors = [] && p.id_mismatches = 0);
  check (Printf.sprintf "%s: and that leaves nothing behind (%s; before %s)" name (show (holds ())) (show working)) (holds () = working);
  gone 7 c;
  pass 0.2;
  check (Printf.sprintf "%s: nothing is left of it (%s)" name (show (holds ()))) (holds () = nothing)

let () =
  Lwt.async_exception_hook := (fun ex -> check ("an exception that would end the firewall: " ^ Printexc.to_string ex) false);
  run "xenstored answers at once";
  starts "xenstored answers at once";
  removals "xenstored answers at once";
  stays "xenstored answers at once";
  (* a request is then on its way while the firewall goes on *)
  Xs.answer := Lwt.pause;
  run "xenstored takes its time";
  starts "xenstored takes its time";
  removals "xenstored takes its time";
  stays "xenstored takes its time";
  check (Printf.sprintf "no transaction was left open (%d)" !Xs.left_open) (!Xs.left_open = 0);
  exit (if !failures = 0 then 0 else 1)
