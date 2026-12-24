(* The firewall's connection to its netvm over the netvm's life: it is there
   as the firewall starts, dies or loses the device before the two are
   connected, comes back as another domain, often with another device. The
   dispatcher's own loops over the simulated Xen and xenstore, with hours of
   simulated time. *)

open World
module Xs = Xen_os.Xs
module St = Xen_os.Stats

let idle = Domains.run_until_idle
let pass = Sim_time.pass ~idle
let time () = Int64.to_float !Sim_time.now /. 1e9

(* what the firewall says at the level warning and above *)
let said = ref []
let () =
  Logs.set_level (Some Logs.Info);
  Logs.set_reporter { Logs.report = fun _ level ~over k msgf ->
      msgf (fun ?header:_ ?tags:_ fmt ->
          Format.kasprintf (fun m ->
              if level <= Logs.Warning then said := m :: !said;
              over (); k ()) fmt) }

(* ---- the netvm and dom0 ---- *)

type netvm = {
  dom : int;
  id : int; (* our device's *)
  mutable alive : bool;
  mutable connects : bool;
  mutable rings : string option list; (* those its netback has taken *)
}

let dead = Hashtbl.create 16
let current : netvm option ref = ref None

let back n = Printf.sprintf "/local/domain/%d/backend/vif/%d/%d" n.dom dom_fw n.id
let front n = Printf.sprintf "device/vif/%d" n.id
let get path = Hashtbl.find_opt Xs.store path

(* dom0's and the netvm's own requests: nobody here waits for their answers *)
let writes dir l = List.iter (fun (k, v) -> Xs.writes (dir ^ "/" ^ k) v) l
let removes path = Linux_netfront.now (Xs.rm None path)

(* the rings our frontend offers *)
let offered n = List.map (fun key -> get (front n ^ "/" ^ key)) [ "tx-ring-ref"; "rx-ring-ref"; "event-channel" ]

(* Its netback, as Linux's (set_backend_state): it takes the rings of a
   frontend that says Connected as it becomes Connected itself, and never looks
   at them again until the frontend has closed or is Initialising. *)
let netback n =
  let goes_to states = List.iter (fun state -> writes (back n) [ ("state", state) ]) states in
  if n.alive && n.connects then
    match (get (back n ^ "/state"), get (front n ^ "/state")) with
    | Some "2", Some "4" -> n.rings <- offered n; goes_to [ "4" ]
    | Some ("5" | "6"), Some "4" -> n.rings <- offered n; goes_to [ "2"; "4" ]
    | Some "4", Some "5" -> goes_to [ "5" ]
    | Some ("4" | "5"), Some "6" -> goes_to [ "5"; "6" ]
    | Some ("4" | "5" | "6"), Some "1" -> goes_to [ "5"; "6"; "2" ]
    | _ -> ()

let () =
  Xs.denied := (fun path ->
      match Scanf.sscanf path "/local/domain/%d/" Fun.id with
      | dom -> Hashtbl.mem dead dom
      | exception _ -> false)

let next_dom = ref 100

(* A netvm starts, step by step: dom0 makes the device (the one before is
   gone by then), its netback says what it can do and is ready. With [dom] it
   is the netvm that runs already as that domain. *)
let starts ?(connects = true) ?dom ~id () =
  let dom = match dom with Some dom -> dom | None -> incr next_dom; !next_dom in
  let n = { dom; id; alive = true; connects; rings = [] } in
  ( n,
    [ (fun () ->
          removes "device/vif";
          current := Some n;
          writes (back n) [ ("frontend", front n); ("state", "1") ];
          writes (front n) [ ("backend-id", string_of_int n.dom); ("mac", Macaddr.to_string mac_fu); ("state", "1"); ("backend", back n) ]);
      (fun () -> if n.alive then writes (back n) [ ("feature-rx-copy", "1"); ("feature-sg", "1"); ("feature-gso-tcpv4", "1") ]);
      (fun () -> if n.alive then writes (back n) [ ("state", "2") ]) ] )

let arrives ?connects ?dom ~id () =
  let n, steps = starts ?connects ?dom ~id () in
  List.iter (fun step -> step ()) steps;
  n

(* its domain is gone, and our device still names it *)
let dies n =
  n.alive <- false;
  Hashtbl.replace dead n.dom ();
  removes (Printf.sprintf "/local/domain/%d" n.dom)

(* dom0 takes the device away: from a netvm that lives *)
let detached n =
  writes (back n) [ ("state", "5") ];
  n.alive <- false;
  removes (back n);
  removes (front n)

(* ---- the firewall ---- *)

let ended = ref None

let config = { Dao.from_cmdline = false; netvm_ip; our_ip = fw_ip; dns = ip "10.139.1.1"; dns2 = ip "10.139.1.2" }

let firewall_starts () =
  St.current := dom_fw;
  ended := None;
  said := [];
  let router =
    Dispatcher.create ~client_gso:false ~config ~clients:(Linux_netfront.now (Client_eth.create config))
      ~nat:(My_nat.create ~max_entries:5000) ~uplink:None in
  (* as unikernel.ml runs them *)
  Lwt.async (fun () ->
      Lwt.catch
        (fun () ->
          Lwt.choose
            [ Dispatcher.uplink_wait_update () router; Dispatcher.uplink_watch_backend () router;
              Dispatcher.uplink_listen Mirage_mtime.elapsed_ns (Lwt_mvar.create_empty ()) router ])
        (fun ex -> ended := Some (Printexc.to_string ex); Lwt.return_unit));
  router

let connected (router : Dispatcher.t) =
  match (router.uplink, !current) with
  | Some u, Some n -> n.alive && u.backend = back n && n.rings = offered n && not router.uplink_lost
  | _ -> false

(* time goes by until the firewall has its netvm, at most [most] seconds *)
let rec connects_within most router =
  idle ();
  Option.iter netback !current;
  idle ();
  if connected router then true
  else if most <= 0. || !ended <> None then false
  else (pass 0.5; connects_within (most -. 0.5) router)

(* what the firewall holds *)
let holds () = (!Xs.waits, grants (), !St.offered, Sim_time.sleeping ())
let show (w, g, o, s) = Printf.sprintf "%d watches, %d granted pages, %d event channels, %d timers" w g o s

let fresh_xen () =
  Xs.reset ();
  current := None;
  Xs.writes "domid" (string_of_int dom_fw)

(* the test is over: nothing of it for the next one, once its timers have run out *)
let over (router : Dispatcher.t) =
  Option.iter (fun (u : Dispatcher.uplink) -> Linux_netfront.now (Dispatcher.disconnect_uplink u)) router.uplink;
  pass 60.

let fate () = match !ended with None -> "" | Some e -> "; the firewall ended: " ^ e
let warnings () = match !said with [] -> "" | l -> "; said: " ^ String.concat " | " (List.rev l)

let scenarios name =
  let case what f = fresh_xen (); let router = f () in over router; ignore what in
  let is name' ok = check (Printf.sprintf "%s: %s%s%s" name name' (fate ()) (if ok then "" else warnings ())) ok in
  let usual = ref (0, 0, 0, 0) in
  case "there" (fun () ->
      let before = holds () in
      ignore (arrives ~id:0 ());
      let router = firewall_starts () in
      let ok = connects_within 0. router in
      let silent = !said = [] in
      pass 30.; (* nobody answers its ARP request here *)
      let w, g, o, s = holds () and w', g', o', s' = before in
      usual := (w - w', g - g', o - o', s - s');
      is (Printf.sprintf "a netvm that is there is connected at once, without a word (it takes %s)" (show !usual)) (ok && silent);
      router);
  (* ---- it goes away before the two are connected ---- *)
  let goes_away how gone ~id ~after =
    case how (fun () ->
        let before = holds () in
        let n = arrives ~connects:false ~id:0 () in
        let router = firewall_starts () in
        pass 1.;
        let tried = get "device/vif/0/state" = Some "4" in
        gone n;
        pass after;
        let words = List.length !said in
        ignore (arrives ~id ());
        let t0 = time () in
        let ok = connects_within 120. router in
        is (Printf.sprintf "the netvm %s while we connect, and is back after %.0f s with the device %d: connected %.1f s later (%d warnings)"
              how after id (time () -. t0) words)
          (tried && ok && time () -. t0 <= 6. && words <= 3 + int_of_float (after /. 3600.) && (words >= 1 || after = 0.));
        pass 30.;
        let w, g, o, s = holds () and w', g', o', s' = before in
        let left = (w - w', g - g', o - o', s - s') in
        check (Printf.sprintf "%s: and nothing is left of the first try (%s)" name (show left)) (left = !usual);
        router) in
  goes_away "dies" dies ~id:0 ~after:30.;
  goes_away "dies" dies ~id:1 ~after:86400.;
  goes_away "loses our device" detached ~id:0 ~after:30.;
  goes_away "loses our device" detached ~id:1 ~after:3600.;
  goes_away "restarts at once," dies ~id:0 ~after:0.;
  goes_away "restarts at once," detached ~id:0 ~after:0.;
  (* ---- it was gone already ---- *)
  List.iter (fun (how, before, id) ->
      case how (fun () ->
          before ();
          let router = firewall_starts () in
          pass 7200.;
          let words = List.length !said in
          ignore (arrives ~id ());
          let ok = connects_within 10. router in
          is (Printf.sprintf "%s as we start, and one comes two hours later with the device %d: connected (%d warnings)" how id words)
            (ok && words >= 1 && words <= 5);
          router))
    [ ("the netvm is dead", (fun () -> dies (arrives ~id:0 ())), 0);
      ("the netvm is dead", (fun () -> dies (arrives ~id:0 ())), 1);
      ("there is no device", (fun () -> ()), 0);
      ("there is no device", (fun () -> ()), 1) ];
  (* ---- its netback has yet to say what it can do ---- *)
  case "early" (fun () ->
      let _, steps = starts ~id:0 () in
      let router = firewall_starts () in
      List.iter (fun step -> step (); pass 1.) steps;
      let ok = connects_within 10. router in
      is "a device whose netvm has not yet said what it can do is waited for" ok;
      router);
  (* ---- again and again ---- *)
  case "again" (fun () ->
      let before = holds () in
      let n = ref (arrives ~connects:false ~id:0 ()) in
      let router = firewall_starts () in
      pass 1.;
      for k = 1 to 40 do
        (if k land 1 = 0 then dies else detached) !n;
        pass 61.;
        n := arrives ~connects:false ~id:(k land 1) ();
        pass 1.
      done;
      dies !n;
      ignore (arrives ~id:1 ());
      let ok = connects_within 120. router in
      pass 30.;
      let w, g, o, s = holds () and w', g', o', s' = before in
      let left = (w - w', g - g', o - o', s - s') in
      is (Printf.sprintf "it goes away over and over while we connect: connected in the end, and nothing is left of 40 tries (%s)" (show left))
        (ok && left = !usual);
      router);
  (* ---- once connected ---- *)
  case "restart" (fun () ->
      let n = arrives ~id:0 () in
      let router = firewall_starts () in
      let first = connects_within 0. router in
      pass 60.;
      dies n;
      pass 20.;
      let lost = router.uplink = None && router.uplink_lost in
      let half = arrives ~connects:false ~id:0 () in
      pass 1.;
      detached half;
      pass 300.;
      ignore (arrives ~id:1 ());
      let ok = connects_within 120. router in
      is "a netvm that was connected dies, the next one loses our device while we connect, a third stays: connected" (first && lost && ok);
      router)

(* ---- any order ---- *)

(* Between any two requests of the firewall to xenstore its netvm may start,
   die, lose the device, or be slow. In the end one stays. *)
let chaos seeds =
  Xs.answer := Lwt.pause;
  let bad = ref [] and granted = grants () in
  for seed = 1 to seeds do
    let r = Random.State.make [| seed |] in
    let some n = Random.State.int r n in
    fresh_xen ();
    let todo = ref [] in
    let arrive () = todo := snd (starts ~connects:(some 4 > 0) ~id:(some 2) ()) in
    if some 4 > 0 then begin arrive (); if some 3 > 0 then (List.iter (fun step -> step ()) !todo; todo := []) end;
    let router = firewall_starts () in
    for _ = 1 to 40 do
      (match some 8 with
       | 0 -> Option.iter (fun n -> if n.alive then dies n) !current; todo := []
       | 1 -> Option.iter (fun n -> if n.alive then detached n) !current; todo := []
       | 2 when (match !current with Some n -> not n.alive | None -> true) && !todo = [] -> arrive ()
       | 3 -> pass (float_of_int (some 20))
       | 4 -> Option.iter netback !current
       | _ -> (match !todo with step :: l -> step (); todo := l | [] -> ()));
      for _ = 1 to some 12 do
        St.current := dom_fw;
        Lwt.wakeup_paused ()
      done
    done;
    Option.iter (fun n -> if n.alive then dies n) !current;
    pass (float_of_int (some 100));
    ignore (arrives ~id:(some 2) ());
    if not (connects_within 200. router) then bad := (seed, fate ()) :: !bad;
    over router
  done;
  check (Printf.sprintf "the netvm comes and goes at any moment: it has given back every page (%d)" (grants () - granted))
    (grants () = granted);
  check (Printf.sprintf "the netvm comes and goes at any moment: connected to the last one, %d of %d times%s" (seeds - List.length !bad) seeds
           (match List.rev !bad with [] -> "" | (seed, how) :: _ -> Printf.sprintf " (first not with seed %d%s)" seed how))
    (!bad = [])

(* The netvm goes away once, after each number of the firewall's requests to
   xenstore from its start until it has been connected for a while. The next
   device is there 30 s later or at once, before the firewall's next request:
   the one it has just found is another netvm's then, or a new one of the same
   netvm. With [later] that happens to its second uplink. *)
let after_each_request () =
  Xs.answer := Lwt.pause;
  List.iter (fun (how, gone, wait, whose, id, later) ->
      let was = ref [] and bad = ref [] in
      for k = 0 to 60 do
        let step () = St.current := dom_fw; Lwt.wakeup_paused () in
        fresh_xen ();
        let n = ref (arrives ~id:0 ()) in
        let router = firewall_starts () in
        if later then begin
          ignore (connects_within 5. router);
          pass 30.;
          dies !n;
          pass 30.;
          n := arrives ~id:0 ()
        end;
        for _ = 1 to k do step (); netback !n done;
        if connected router then was := k :: !was;
        gone !n;
        if wait > 0. then begin
          for _ = 1 to 200 do step () done;
          pass wait
        end;
        let dom = match whose with `Same_netvm -> Some !n.dom | `Another -> None in
        ignore (arrives ?dom ~id ());
        if not (connects_within 200. router) then bad := k :: !bad;
        over router
      done;
      let numbers l = String.concat " " (List.rev_map string_of_int l) in
      check (Printf.sprintf "the netvm of the %s uplink %s after 0 to 60 requests (in %d cases it was connected by then), and there is %s device %d %s: connected each time%s"
               (if later then "second" else "first") how (List.length !was)
               (match whose with `Same_netvm -> "its new" | `Another -> "another one's") id
               (if wait > 0. then Printf.sprintf "%.0f s later" wait else "at once")
               (if !bad = [] then "" else ", but not after " ^ numbers !bad))
        (!bad = [] && !was <> [] && List.length !was < 61))
    [ ("dies", dies, 30., `Another, 0, false); ("dies", dies, 30., `Another, 1, false);
      ("takes our device away", detached, 30., `Another, 0, false);
      ("takes our device away", detached, 30., `Another, 1, false);
      ("dies", dies, 0., `Another, 0, false); ("dies", dies, 0., `Another, 1, false);
      ("takes our device away", detached, 0., `Another, 0, false);
      ("takes our device away", detached, 0., `Another, 1, false);
      ("takes our device away", detached, 0., `Same_netvm, 0, false);
      ("takes our device away", detached, 0., `Same_netvm, 1, false);
      ("dies", dies, 0., `Another, 0, true);
      ("takes our device away", detached, 0., `Another, 0, true);
      ("takes our device away", detached, 0., `Same_netvm, 0, true) ]

(* It goes after the firewall's kth request, and the next one after the jth
   from then on; a third comes 3 s later and stays. *)
let twice () =
  Xs.answer := Lwt.pause;
  List.iter (fun (what, first, whose, id, second) ->
      let bad = ref [] and cases = ref 0 in
      for k' = 0 to 10 do
        for j' = 0 to 15 do
          let k = 3 * k' and j = 2 * j' in
          incr cases;
          let steps count n =
            for _ = 1 to count do St.current := dom_fw; Lwt.wakeup_paused (); netback n done in
          fresh_xen ();
          let n = arrives ~id:0 () in
          let router = firewall_starts () in
          steps k n;
          first n;
          let n = arrives ?dom:(match whose with `Same_netvm -> Some n.dom | `Another -> None) ~id () in
          steps j n;
          second n;
          pass 3.;
          ignore (arrives ~id:0 ());
          if not (connects_within 200. router) then bad := (k, j) :: !bad;
          over router
        done
      done;
      check (Printf.sprintf "%s: connected to the third in %d of %d cases%s" what
               (!cases - List.length !bad) !cases
               (match List.rev !bad with [] -> "" | (k, j) :: _ -> Printf.sprintf " (first not after %d and %d requests)" k j))
        (!bad = []))
    [ ("one netvm's device 0 goes, and then the next one's device 0", detached, `Another, 0, detached);
      ("one netvm's device 0 goes, and then the next one's device 1", detached, `Another, 1, detached);
      ("one netvm's device 0 goes, is made again, and goes again", detached, `Same_netvm, 0, detached);
      ("one netvm dies, and then the next one's device 1 goes", dies, `Another, 1, detached);
      ("one netvm's device 0 goes, and then the next netvm dies", detached, `Another, 0, dies) ]

(* xenstored refuses a request, the kth of its kind of the first connection,
   and with [again] the one after it as well. Some of the reads come when we
   have told the netvm that we are connected: its netback has our rings by
   then, and those of the next attempt are others.

   With [hangs] the netvm hangs in just those cases, for half a minute: that is
   longer than we wait for it to let go of our device. It sees nothing of what
   we do meanwhile, but only what there is in xenstore afterwards, and must not
   find rings there that it would never look at. *)
let one_refused ?(hangs = false) (what, hook, again) =
  Xs.answer := Lwt.pause;
  let bad = ref [] and refused = ref 0 and late = ref 0 and open_before = !Xs.left_open in
  for k = 1 to 60 do
    fresh_xen ();
    let left = ref k in
    let n = arrives ~id:0 () in
    hook := (fun () ->
        decr left;
        if !left = 0 && get (back n ^ "/state") = Some "4" then (incr late; if hangs then n.connects <- false);
        !left = 0 || (again && !left = -1));
    let router = firewall_starts () in
    if hangs && not (connects_within 30. router) then n.connects <- true;
    if not (connects_within 60. router) then bad := k :: !bad;
    hook := (fun () -> false);
    if !left <= 0 then incr refused;
    over router
  done;
  check (Printf.sprintf "xenstored refuses %s as we connect (%d cases, in %d of them the netvm is connected already%s): connected in the end%s"
           what !refused !late (if hangs then ", and hangs then for 30 s" else "")
           (match List.rev !bad with [] -> "" | l -> ", but not without number " ^ String.concat " " (List.map string_of_int l)))
    (!bad = [] && !refused >= 5 && (not hangs || !late > 0));
  check (Printf.sprintf "and no transaction stays open (%d did)" (!Xs.left_open - open_before)) (!Xs.left_open = open_before)

(* It refuses a read as the netvm says for the last time how our device is. *)
let last_word_refused (what, goes) =
  let bad = ref [] and refused = ref 0 in
  for k = 1 to 10 do
    fresh_xen ();
    let n = arrives ~id:0 () in
    let router = firewall_starts () in
    let ok = connects_within 60. router in
    pass 1.;
    let left = ref k in
    Xs.refuse_read := (fun () -> decr left; !left = 0);
    goes n;
    pass 20.;
    Xs.refuse_read := (fun () -> false);
    if !left <= 0 then incr refused;
    if not (ok && router.uplink_lost) then bad := k :: !bad;
    over router
  done;
  check (Printf.sprintf "%s, and xenstored refuses one of our reads then (%d cases): noticed%s" what !refused
           (match List.rev !bad with [] -> "" | l -> ", but not without number " ^ String.concat " " (List.map string_of_int l)))
    (!bad = [] && !refused >= 1)

let settings =
  List.map (fun (key, ip) -> (key, Ipaddr.V4.to_string ip))
    [ ("/qubes-ip", fw_ip); ("/qubes-gateway", netvm_ip);
      ("/qubes-primary-dns", config.dns); ("/qubes-secondary-dns", config.dns2) ]

(* Our settings are not all in QubesDB when the device is found: it is another
   one by the time they are. *)
let settings_come_late () =
  List.iter (fun (what, gone, whose, id) ->
      fresh_xen ();
      Qubes.DB.set (List.remove_assoc "/qubes-primary-dns" settings);
      let n = arrives ~id:0 () in
      let router = firewall_starts () in
      pass 5.;
      let early = router.uplink <> None || get (front n ^ "/state") = Some "4" in
      gone n;
      pass 5.;
      ignore (arrives ?dom:(match whose with `Same_netvm -> Some n.dom | `Another -> None) ~id ());
      pass 5.;
      Qubes.DB.set settings;
      let ok = connects_within 20. router in
      check (Printf.sprintf "the netvm %s while its settings are awaited, and there is %s device %d: connected%s" what
               (match whose with `Same_netvm -> "its new" | `Another -> "another one's") id (fate ()))
        (ok && not early);
      over router)
    [ ("takes our device away", detached, `Another, 0); ("takes our device away", detached, `Another, 1);
      ("takes our device away", detached, `Same_netvm, 0); ("dies", dies, `Another, 0); ("dies", dies, `Another, 1) ]

let () =
  Lwt.async_exception_hook := (fun ex -> check ("an exception in a thread of its own: " ^ Printexc.to_string ex) false);
  Nat_table.seed_hash 0x2545f491;
  Qubes.DB.set settings;
  scenarios "xenstored answers at once";
  Xs.answer := Lwt.pause;
  scenarios "xenstored takes its time";
  settings_come_late ();
  List.iter one_refused
    [ ("one of our writes", Xs.refuse_write, false); ("two of our writes", Xs.refuse_write, true);
      ("one of our reads", Xs.refuse_read, false); ("two of our reads", Xs.refuse_read, true) ];
  List.iter (one_refused ~hangs:true)
    [ ("one of our reads", Xs.refuse_read, false); ("two of our reads", Xs.refuse_read, true) ];
  List.iter last_word_refused
    [ ("the netvm closes our device", (fun n -> writes (back n) [ ("state", "5") ])); ("dom0 takes our device away", detached);
      ("the netvm dies", dies) ];
  after_each_request ();
  twice ();
  chaos (match Sys.argv with [| _; n |] -> int_of_string n | _ -> 200);
  check (Printf.sprintf "no transaction with xenstored was left open (%d were)" !Xs.left_open) (!Xs.left_open = 0);
  exit (if !failures = 0 then 0 else 1)
