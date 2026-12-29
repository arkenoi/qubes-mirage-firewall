(* An HVM's two vifs, its stub domain's and its own, with one IP address: the
   first to connect has the address, the other waits for it, and gets it when
   the first closes, even if that one does not finish the close. The
   firewall's dispatcher and mirage-net-xen's netback over the simulated Xen
   and xenstore, with minutes of simulated time, as in vif_test.ml. *)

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
let addr_of = ref (fun dom -> Ipaddr.V4.of_int32 (Int32.of_int (0x0a890000 + dom)))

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
           { Dao.ClientVif.domid = dom; device_id = 0 } (!addr_of dom) () ~cleanup_tasks));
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

let x = ip "10.137.0.50"
let holder () = match Client_eth.lookup router.Dispatcher.clients x with Some l -> l#log_header | None -> "nobody"
let named dom = Printf.sprintf "dom%d:10.137.0.50" dom
let arp dom =
  let mac = Printf.sprintf "\x00\x16\x3e\x5e\x6c%c" (Char.chr dom) in
  "\xff\xff\xff\xff\xff\xff" ^ mac ^ "\x08\x06\x00\x01\x08\x00\x06\x04\x00\x01" ^ mac ^ Ipaddr.V4.to_octets x
  ^ "\x00\x00\x00\x00\x00\x00" ^ Ipaddr.V4.to_octets fw_ip
(* how many of 20 ARP questions of [dom] are answered: its rings are served *)
let answers dom =
  let p = Hashtbl.find netfronts dom in
  let before = List.length p.Linux_netfront.got in
  (try
     Linux_netfront.set_dom dom; Linux_netfront.refill p;
     for _ = 1 to 20 do
       Linux_netfront.set_dom dom;
       Linux_netfront.send p (arp dom);
       idle ();
       Linux_netfront.take p;
       Linux_netfront.refill p
     done
   with Failure _ -> ());
  St.current := dom_fw;
  List.length p.got - before
(* as xennet_bus_close: Closing, wait for our Closing, Closed, wait for our Closed *)
let closes ?(direct = false) dom =
  if direct then (set_state dom "6"; pass 0.5; state (client_back dom))
  else begin
    set_state dom "5"; pass 0.5;
    let a = state (client_back dom) in
    set_state dom "6"; pass 0.5;
    a ^ state (client_back dom)
  end
let online dom = match xs_read (client_back dom ^ "/online") with s -> s | exception _ -> "-"

let cold_boot name ~first ~second ~direct =
  let nothing = holds () in
  let c1 = attached first in
  connects first; pass 1.;
  let h1 = holder () in
  let c2 = attached second in
  connects second; pass 1.;
  (* the one that waits closes once and comes back, as Windows' driver before it connects for good *)
  let cyc = closes second in
  let hc = holder () in
  set_state second "1"; pass 0.5;
  connects second; pass 1.;
  let h2 = if hc = named first then holder () else "after the cycle " ^ hc in
  let a2 = answers second in
  ignore cyc;
  let how = closes ~direct first in
  pass 1.;
  let h3 = holder () in
  check (Printf.sprintf "%s: dom %d has the address (%s), dom %d comes and waits (%s; %d of 20 ARP answers), dom %d closes with online 1 (our states %s), then dom %d has it (%s)"
           name first h1 second h2 a2 first how second h3)
    (h1 = named first && h2 = named first && h3 = named second);
  check (Printf.sprintf "%s: the closed vif's directory stays (state %s, online %s) and the other is served (%d of 20, state %s)"
           name (state (client_back first)) (online first) (answers second) (state (client_back second)))
    (state (client_back first) = "6" && online first = "1" && answers second = 20 && state (client_back second) = "4");
  (* an hour later nothing has changed *)
  pass 3600.;
  check (Printf.sprintf "%s: an hour later: %s, %d of 20, first's state %s" name (holder ()) (answers second) (state (client_back first)))
    (holder () = named second && answers second = 20 && state (client_back first) = "6");
  (* the first comes back (its driver starts again): it must wait, the second keeps the address *)
  set_state first "1"; pass 1.;
  let back = state (client_back first) in
  connects first; pass 1.;
  check (Printf.sprintf "%s: the first comes back (our state %s, then %s): the address stays with %s, second %d of 20"
           name back (state (client_back first)) (holder ()) (answers second))
    (holder () = named second && answers second = 20);
  (* the second closes: the first gets it *)
  let how = closes ~direct second in
  pass 1.;
  check (Printf.sprintf "%s: the second closes (%s): %s has the address, %d of 20" name how (holder ()) (answers first))
    (holder () = named first && answers first = 20);
  let r1 = taken_away ~late:false second in
  let r2 = taken_away ~late:false first in
  ignore (c1, c2);
  pass 2.;
  check (Printf.sprintf "%s: dom0 takes both away: %s (%.1f s), %s (%.1f s); holder %s; left: %s (before %s)"
           name (fst r1) (snd r1) (fst r2) (snd r2) (holder ()) (show (holds ())) (show nothing))
    (fst r1 = "done" && fst r2 = "done" && holder () = "nobody" && holds () = nothing)

(* the second vif is connected only after the first has closed *)
let one_after_the_other name ~first ~second =
  let nothing = holds () in
  let _c1 = attached first in
  connects first; pass 1.;
  let _c2 = attached second in
  pass 1.;
  let how = closes first in
  let h = holder () in
  connects second; pass 1.;
  check (Printf.sprintf "%s: first closes (%s; then %s), second connects: %s, %d of 20" name how h (holder ()) (answers second))
    (h = "nobody" && holder () = named second && answers second = 20);
  let r1 = taken_away ~late:false first in
  let r2 = taken_away ~late:false second in
  pass 2.;
  check (Printf.sprintf "%s: both taken away: %s, %s; left %s (before %s)" name (fst r1) (fst r2) (show (holds ())) (show nothing))
    (fst r1 = "done" && fst r2 = "done" && holds () = nothing)

(* the holder says Closing and no more *)
let stuck name ~first ~second =
  let nothing = holds () in
  let _c1 = attached first in
  connects first; pass 1.;
  let _c2 = attached second in
  connects second; pass 1.;
  set_state first "5"; pass 1.;
  let s1 = state (client_back first) and h1 = holder () in
  pass 600.;
  check (Printf.sprintf "%s: the holder says Closing and stops: our state %s, address with %s; ten minutes later %s (second: %d of 20 ARP)"
           name s1 h1 (holder ()) (answers second))
    (holder () = named second);
  let r1 = taken_away ~late:false first in
  pass 1.;
  let h2 = holder () in
  let r2 = taken_away ~late:false second in
  pass 2.;
  check (Printf.sprintf "%s: taken away: %s (%.1f s) then holder %s, %s; left %s (before %s)" name (fst r1) (snd r1) h2 (fst r2) (show (holds ())) (show nothing))
    (fst r2 = "done" && holds () = nothing)

(* the qube is killed: one look at backend/vif finds both gone, and the
   firewall gives up both in one turn, in either order. The waiting one must
   not take the address then. *)
let both_at_once name ~first ~second ~holder_first =
  let nothing = holds () in
  let c1 = attached first in
  connects first; pass 1.;
  let c2 = attached second in
  connects second; pass 1.;
  let h1 = holder () in
  let gone, go = Lwt.wait () in
  Lwt.on_success gone (fun () ->
      List.iter Cleanup.cleanup (if holder_first then [ c1; c2 ] else [ c2; c1 ]));
  St.current := dom_fw;
  Lwt.wakeup go (); idle ();
  pass 5.;
  let h2 = holder () in
  List.iter (fun dom -> ignore (taken_away ~late:false dom)) [ first; second ];
  pass 2.;
  check (Printf.sprintf "%s: holder %s, then both gone at once: %s; left %s (before %s)" name h1 h2 (show (holds ())) (show nothing))
    (h1 = named first && h2 = "nobody" && holds () = nothing)

let () =
  Lwt.async_exception_hook := (fun ex -> check ("an exception that would end the firewall: " ^ Printexc.to_string ex) false);
  addr_of := (fun _ -> x);
  let all name =
    cold_boot (name ^ ", stub domain 6 first") ~first:6 ~second:5 ~direct:false;
    cold_boot (name ^ ", guest 5 first") ~first:5 ~second:6 ~direct:false;
    cold_boot (name ^ ", Closed at once") ~first:6 ~second:5 ~direct:true;
    one_after_the_other (name ^ ", one after the other") ~first:6 ~second:5;
    one_after_the_other (name ^ ", one after the other, guest first") ~first:5 ~second:6;
    stuck (name ^ ", stuck") ~first:6 ~second:5;
    both_at_once (name ^ ", killed, the holder first") ~first:6 ~second:5 ~holder_first:true;
    both_at_once (name ^ ", killed, the waiting one first") ~first:6 ~second:5 ~holder_first:false in
  all "xenstored answers at once";
  Xs.answer := Lwt.pause;
  all "xenstored takes its time";
  exit (if !failures = 0 then 0 else 1)
