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
let xs_write dir = List.iter (fun (k, v) -> now (Xs.write None (dir ^ "/" ^ k) v))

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
let times dom = List.rev (Option.value ~default:[] (Hashtbl.find_opt served dom))
let () =
  Xs.on_write := (fun path v ->
      if v = "2" then
        Scanf.ksscanf path (fun _ _ -> ()) "backend/vif/%d/0/state%!"
          (fun dom -> Hashtbl.replace served dom (time () :: Option.value ~default:[] (Hashtbl.find_opt served dom))))

(* A client's netfront makes new rings and says so. [broken]: the producer
   index of its transmit ring is far beyond what a ring holds. *)
let connects ?(broken = false) ?(state = "4") dom =
  let p = Linux_netfront.create ~dom ~level:256 in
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
  St.current := dom_fw;
  xs_write (client_back dom) [ ("frontend", own dom); ("frontend-id", string_of_int dom); ("online", "1") ];
  xs_write (own dom)
    [ ("backend", client_back dom); ("backend-id", string_of_int dom_fw); ("mac", Printf.sprintf "00:16:3e:5e:6c:%02x" dom);
      ("request-rx-copy", "1"); ("feature-rx-notify", "1"); ("feature-sg", "1"); ("state", "1") ];
  let cleanup_tasks = Cleanup.create () in
  Lwt.async (fun () ->
      Lwt.catch (fun () ->
          Dispatcher.add_client Mirage_mtime.elapsed_ns (fun _ -> Lwt.return (Error (`Msg "no dns"))) [] ~router
            { Dao.ClientVif.domid = dom; device_id = 0 } (Ipaddr.V4.of_int32 (Int32.of_int (0x0a890000 + dom))) () ~cleanup_tasks)
        (fun _ -> Lwt.return_unit));
  idle ();
  cleanup_tasks

let gone dom cleanup_tasks =
  St.current := dom_fw;
  now (Xs.rm None (own dom));
  idle ();
  now (Xs.rm None (client_back dom));
  Cleanup.cleanup cleanup_tasks;
  idle ()

(* dom0 takes the vif away, as libxl does it: online is 0, a backend that is
   not Closed is asked to close, and then the backend's directory is waited
   for, 10 s long. How long it took, a minute at most. *)
let taken_away ?(meanwhile = ignore) dom =
  let back = client_back dom and began = time () in
  St.current := dom_fw;
  xs_write back [ ("online", "0") ];
  if state back <> "6" then xs_write back [ ("state", "5") ];
  idle ();
  meanwhile ();
  let rec wait () = if state back <> "-" && time () -. began < 60. then (pass 0.1; wait ()) in
  wait ();
  time () -. began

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
  (* It breaks its ring while connected, and resets as it is told to *)
  let breaks_and_resets () =
    ignore (closes_and_returns 7 ~broken:true);
    let broke = time () in
    set_state 7 "5"; set_state 7 "6"; set_state 7 "1";
    let rec until_offered n = if state (client_back 7) <> "2" && n < 2000 then (pass 0.05; until_offered (n + 1)) in
    until_offered 0;
    connects 7;
    time () -. broke in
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
  List.iter (fun (what, after, start, meanwhile) ->
      let c = attached 7 in
      start ();
      pass after;
      let n = List.length (times 7) in
      let took = taken_away ~meanwhile 7 in
      pass 100.;
      let again = List.length (times 7) - n in
      check (Printf.sprintf "%s: dom0 takes the vif away from a client %s: done after %.1f s, and offered %d times more" name what took again)
        (took < 5. && again = 0);
      gone 7 c;
      pass 0.2;
      check (Printf.sprintf "%s: and nothing is left of it (%s)" name (show (holds ()))) (holds () = nothing))
    ([ ("that works", 5., (fun () -> connects 7), closes);
       ("whose device is closed", 5., (fun () -> connects 7; closes ()), ignore);
       ("that has not started its device", 5., ignore, ignore);
       ("that is starting its device", 5., (fun () -> connects 7; closes (); pass 1.; set_state 7 "1"), (fun () -> connects ~state:"3" 7));
       ("that stays Connected on its broken ring", 5., broken "4", ignore);
       ("that stays Connected on its broken ring and mends it then", 5., broken "4", (fun () -> connects ~state:"3" 7)) ]
     @ List.map (fun after ->
         (Printf.sprintf "%g s after it broke its ring for the first time" after, after, broken "3", (fun () -> connects ~state:"3" 7)))
         [ 0.05; 0.5; 2.; 20.; 40.; 130.; 200. ])

let () =
  Lwt.async_exception_hook := (fun ex -> check ("an exception that would end the firewall: " ^ Printexc.to_string ex) false);
  run "xenstored answers at once";
  removals "xenstored answers at once";
  (* a request is then on its way while the firewall goes on *)
  Xs.answer := Lwt.pause;
  run "xenstored takes its time";
  removals "xenstored takes its time";
  exit (if !failures = 0 then 0 else 1)
