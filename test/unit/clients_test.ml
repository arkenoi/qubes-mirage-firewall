(* The firewall's clients as xenstore shows them: qubes come and go, and their
   directories with them, at any moment. The firewall's own wait_clients, over
   the simulated Xen (world.ml), with the real Dao. The time is the test's own. *)

open World
open Linux_netfront
module Xs = Xen_os.Xs

let ip_of dom = Ipaddr.V4.of_string_exn (Printf.sprintf "10.137.0.%d" (100 + dom))

let idle () = set_dom dom_fw; Domains.run_until_idle ()
let pass = Sim_time.pass ~idle

(* dom0 starts a qube behind the firewall: its device's two directories, and
   what its frontend writes *)
let starts dom =
  let p = Linux_netfront.create ~dom ~level:256 in
  let own = Printf.sprintf "/local/domain/%d/device/vif/0" dom and back = client_back dom in
  set_dom dom_fw;
  xs_write own
    [ ("backend", back); ("backend-id", string_of_int dom_fw); ("mac", Printf.sprintf "00:16:3e:5e:6d:%02x" dom);
      ("request-rx-copy", "1"); ("feature-rx-notify", "1"); ("feature-sg", "1"); ("tx-ring-ref", string_of_int p.tx_gref);
      ("rx-ring-ref", string_of_int p.rx_gref); ("event-channel", string_of_int p.port); ("state", "3") ];
  (* the address last: it is what the firewall takes a client up for *)
  xs_write back [ ("frontend", own); ("frontend-id", string_of_int dom); ("online", "1"); ("state", "1"); ("ip", Ipaddr.V4.to_string (ip_of dom)) ];
  Domains.run_until_idle ()

let remove dom =
  let under = client_back dom ^ "/" in
  let keys = Hashtbl.fold (fun k _ l -> if String.starts_with ~prefix:under k then k :: l else l) Xs.store [] in
  List.iter (Hashtbl.remove Xs.store) keys

let served w dom = Client_eth.lookup w.router.Dispatcher.clients (ip_of dom) <> None

(* a key somewhere below backend/vif changes: whoever watches it looks again *)
let change () =
  set_dom dom_fw;
  xs_write_key "backend/vif/5/0/hotplug-status" "connected";
  Domains.run_until_idle ()

let runs main = match Lwt.state main with
  | Lwt.Sleep -> ()
  | Return _ -> bad "the main loop has returned"
  | Fail e -> bad "the main loop has ended with %s" (Printexc.to_string e)

let logged = ref []

(* [happens] once, when the firewall is about to look at [path] *)
let when_at ?(looks = Xs.on_directory) path happens =
  let armed = ref true in
  looks := (fun p -> if !armed && p = path then begin armed := false; happens () end);
  armed

let seconds () = Int64.to_float !Sim_time.now /. 1e9

let () =
  Logs.set_level (Some Logs.Warning);
  let report _ _ ~over k msgf = msgf @@ fun ?header:_ ?tags:_ fmt ->
    Format.kasprintf (fun s -> logged := s :: !logged; over (); k ()) fmt in
  Logs.set_reporter { Logs.report };
  let w = make_world ~gso:true ~blank:true ~b_gso:true ~client_gso:false () in
  set_dom dom_fw;
  let main = Dispatcher.wait_clients (fun () -> !Sim_time.now) (fun _ -> Lwt.return (Error (`Msg "no dns"))) [] () w.router in
  starts 5; starts 6;
  if not (served w 5 && served w 6) then bad "they are not served";
  remove 6; change ();
  if served w 6 then bad "one that is gone is still served";
  if not (served w 5) then bad "the other one is not served any more";
  runs main;
  verdict "qubes come and go";

  starts 7;
  let armed = when_at "backend/vif/7" (fun () -> remove 7) in
  change ();
  if !armed then bad "nobody looked";
  runs main;
  if served w 7 then bad "it is still served";
  if not (served w 5) then bad "the other one is not served any more";
  if !logged <> [] then bad "logged: %s" (String.concat "; " !logged);
  starts 8;
  if not (served w 8) then bad "the next one is not served";
  verdict "a client's directory is removed after it was listed and before it is looked at: that client goes, the others stay";

  let refuse ?looks path =
    logged := [];
    let armed = when_at ?looks path (fun () -> raise (Xs_protocol.Error "EIO")) in
    remove 8;
    change ();
    if !armed then bad "nobody looked at %s" path;
    runs main;
    pass 0.5;
    if not (served w 5) then bad "a client is not served any more after an error at %s" path;
    pass 0.6;
    if served w 8 then bad "a client that has gone is still served a second after an error at %s" path;
    if not (served w 5) then bad "a client is not served any more";
    if List.length !logged <> 1 then bad "%d lines in the log about it" (List.length !logged);
    starts 8;
    if not (served w 8) then bad "a client that comes after that is not served" in
  refuse "backend/vif/5";
  refuse "backend/vif";
  refuse ~looks:Xs.on_read "backend/vif/5/0/ip";
  verdict "an error of xenstore is logged and changes nothing; the firewall looks again a second later, and need not be told";

  logged := [];
  let looked = ref [] in
  Xs.on_directory := (fun p ->
      if p = "backend/vif" then begin looked := seconds () :: !looked; raise (Xs_protocol.Error "EIO") end);
  remove 8;
  let since = seconds () in
  change ();
  pass 100.;
  let after = List.rev_map (fun t -> Printf.sprintf "%.0f" (t -. since)) !looked in
  if after <> [ "0"; "1"; "3"; "7"; "15"; "31"; "61"; "91" ] then bad "it looked after %s s" (String.concat ", " after);
  if List.length !logged <> 8 then bad "%d lines in the log" (List.length !logged);
  if not (served w 5) then bad "a client is not served any more";
  starts 9;
  Xs.on_directory := ignore;
  pass 21.5;
  if not (served w 5) then bad "a client is not served any more once it is over";
  if served w 8 then bad "a client that has gone is still served once it is over";
  if not (served w 9) then bad "a client that has come is not served once it is over";
  (* and the next error is one second again *)
  let armed = when_at "backend/vif" (fun () -> raise (Xs_protocol.Error "EIO")) in
  remove 9;
  change ();
  pass 1.1;
  if !armed || served w 9 then bad "it waited for longer than a second after the next error";
  runs main;
  verdict "an error of xenstore that stays: the clients stay too, and it is looked at again after 1, 2, 4 and up to 30 s";

  (* dom0 takes a device away and gives the qube the same one again before the
     directory of the first has gone: the list of the clients never changes *)
  logged := [];
  let own = "/local/domain/5/device/vif/0" and back = client_back 5 in
  let looks = ref 0 in
  Xs.on_directory := (fun p -> if p = "backend/vif" then incr looks);
  Hashtbl.replace Xs.store (back ^ "/online") "0";
  Hashtbl.replace Xs.store (back ^ "/state") "5";
  Xs.something_changed ();
  idle ();
  xs_write_key (own ^ "/state") "5";
  idle ();
  xs_write_key (own ^ "/state") "6";
  idle ();
  let closed = Hashtbl.find_opt Xs.store (back ^ "/state") = Some "6" in
  pass 0.5;
  if served w 5 then bad "it is served while dom0 takes it away";
  let connections = List.length !logged in
  starts 5;
  pass 1.;
  if not closed then bad "the firewall has not closed it";
  if not (served w 5) then bad "it is not served";
  if Hashtbl.find_opt Xs.store (back ^ "/state") <> Some "4" then bad "it is not connected";
  if connections > 0 then bad "logged: %s" (String.concat "; " !logged);
  if !looks = 0 then bad "nobody looked meanwhile";
  runs main;
  verdict "a device that dom0 takes away and makes again within a second is served again, although the clients have stayed the same";
  Xs.on_directory := ignore;

  (* xenstore refuses the watch itself: every wait there is ends with that *)
  Lwt_condition.broadcast_exn !Xs.changed (Xs_protocol.Error "E2BIG");
  idle ();
  pass 1.1;
  runs main;
  starts 9;
  if not (served w 9) then bad "a client that comes later is not served";
  verdict "when its watch is refused the firewall goes on, and watches again after a while";
  Printf.printf "SUMMARY %d passed, %d failed\n" !passes !failures;
  if !failures > 0 then exit 1
