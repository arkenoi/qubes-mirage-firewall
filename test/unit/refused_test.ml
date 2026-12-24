(* xenstored refuses one of our requests, each in turn, while a client starts,
   closes its device and comes back, or loses its vif to dom0. The client's
   driver waits for each of our answers, as Windows' does (FrontendPrepare and
   FrontendClose in xenvif's frontend.c): it is Closed only once our end has
   said Closing, and starts again only once that is Closed. If one of the
   answers never comes, the client has no network until its vif is made anew.
   The firewall's client list and dispatcher and mirage-net-xen's netback over
   the simulated Xen and xenstore; each request is answered at the next turn. *)

open World
module Xs = Xen_os.Xs
module St = Xen_os.Stats

let idle () = St.current := dom_fw; Domains.run_until_idle ()
let pass = Sim_time.pass ~idle
let time () = Int64.to_float !Sim_time.now /. 1e9

let dom = 7
let own = Printf.sprintf "/local/domain/%d/device/vif/0" dom
let back = client_back dom
let get path = Option.value ~default:"-" (Hashtbl.find_opt Xs.store path)

(* what the others write: at once, all of it in one step *)
let put dir l =
  List.iter (fun (k, v) -> Hashtbl.replace Xs.store (dir ^ "/" ^ k) v) l;
  Xs.something_changed ()

(* The client's driver looks at xenstore. [closes]: how often it closes its
   device before it connects. *)
let doing : [ `Start | `Close | `Work ] ref = ref `Start
let closes = ref 0
let front : Linux_netfront.t option ref = ref None
let driver () =
  if get (own ^ "/state") <> "-" then begin
    let state s = if get (own ^ "/state") <> s then put own [ ("state", s) ] in
    match !doing, get (back ^ "/state") with
    | `Start, "2" when !closes > 0 -> decr closes; doing := `Close
    | `Start, "2" ->
      let p = Linux_netfront.create ~dom ~level:8 in
      Linux_netfront.refill p;
      St.current := dom_fw;
      front := Some p;
      doing := `Work;
      put own [ ("tx-ring-ref", string_of_int p.tx_gref); ("rx-ring-ref", string_of_int p.rx_gref);
                ("event-channel", string_of_int p.port); ("state", "4") ]
    | (`Start | `Close), "4" | `Close, "2" -> state "5"
    | (`Start | `Close), "5" -> state "6"
    | `Start, "6" -> state "1"
    | `Close, "6" -> doing := `Start
    | _ -> ()
  end

(* It asks for the gateway's address, and is told. *)
let works () =
  let mac = "\x00\x16\x3e\x5e\x6c\x07" in
  let who_has_the_gateway =
    "\xff\xff\xff\xff\xff\xff" ^ mac ^ "\x08\x06\x00\x01\x08\x00\x06\x04\x00\x01" ^ mac ^ "\x0a\x89\x00\x07"
    ^ "\x00\x00\x00\x00\x00\x00" ^ Ipaddr.V4.to_octets fw_ip in
  match !doing, !front with
  | `Work, Some p when get (back ^ "/state") = "4" ->
    let before = List.length p.got in
    Linux_netfront.set_dom dom;
    Linux_netfront.send p who_has_the_gateway;
    idle ();
    Linux_netfront.take p;
    St.current := dom_fw;
    List.length p.got > before
  | _ -> false

(* The driver sees each of our states: it looks after every turn. *)
let until limit ok =
  let since = time () in
  let turn () =
    St.current := dom_fw;
    Lwt.wakeup_paused ();
    while not (Queue.is_empty Xen_os.Activations.runq) do
      ignore (Xen_os.Activations.deliver_one (Queue.pop Xen_os.Activations.runq))
    done;
    driver () in
  let rec go () =
    if ok () then true
    else if time () -. since > limit then false
    else begin
      for _ = 1 to 10 do turn () done;
      pass 0.05;
      driver ();
      go ()
    end in
  go ()

let dom0_makes_the_vif () =
  doing := `Start;
  put own [ ("backend", back); ("backend-id", string_of_int dom_fw); ("mac", "00:16:3e:5e:6c:07"); ("state", "1");
            ("request-rx-copy", "1"); ("feature-rx-notify", "1"); ("feature-sg", "1") ];
  put back [ ("frontend", own); ("frontend-id", string_of_int dom); ("online", "1"); ("state", "1"); ("ip", "10.137.0.7") ]

(* As libxl_device.c (see vif_test.ml): it waits for Closed, by force after
   10 s, then as long for the end of the directory. *)
let dom0_takes_it_away () =
  let ask () =
    if get (back ^ "/state") <> "-" then
      put back (("online", "0") :: (if get (back ^ "/state") = "6" then [] else [ ("state", "5") ])) in
  let closed () = get (back ^ "/state") = "6" in
  ask ();
  (until 10. closed || (Xs.removes own; ask (); until 10. closed))
  && until 10. (fun () -> get (back ^ "/state") = "-")

let holds () = (!Xs.waits, !St.mapped, !St.bound, Sim_time.sleeping ())
let show (w, m, b, s) = Printf.sprintf "%d watches, %d mapped pages, %d event channels, %d timers" w m b s

let each_in_turn name ~before ~then_ =
  let nothing = holds () in
  List.iter (fun (what, hook, n) ->
      let bad = ref [] and cases = ref 0 and longest = ref 0. and left_over = ref [] in
      let rec case k =
        before ();
        let left = ref k in
        hook := (fun () -> decr left; !left <= 0 && !left > -n);
        let since = time () in
        let good = then_ () in
        longest := max !longest (time () -. since);
        hook := (fun () -> false);
        if not good then
          bad := Printf.sprintf "number %d (our end is at %s, the client's at %s)" k (get (back ^ "/state")) (get (own ^ "/state")) :: !bad;
        Xs.removes own;
        Xs.removes back;
        idle ();
        pass 70.;
        if holds () <> nothing then left_over := Printf.sprintf "number %d: %s" k (show (holds ())) :: !left_over;
        if !left <= 0 then begin
          incr cases;
          if k < 100 then case (k + 1)
        end in
      case 1;
      let list = function [] -> "" | l -> ", but not " ^ String.concat ", " (List.rev l) in
      check (Printf.sprintf "%s, %s refused (each of %d in turn): at most %.1f s%s" name what !cases !longest (list !bad))
        (!bad = [] && !cases > 0);
      check (Printf.sprintf "%s, %s refused: nothing is left of it (%s)%s" name what (show nothing) (list !left_over)) (!left_over = []))
    [ ("a read", Xs.refuse_read, 1); ("two reads", Xs.refuse_read, 2); ("a write", Xs.refuse_write, 1);
      ("two writes", Xs.refuse_write, 2); ("a transaction", Xs.refuse_transaction, 1);
      ("two transactions", Xs.refuse_transaction, 2) ]

let () =
  Lwt.async_exception_hook := (fun ex -> check ("an exception that would end the firewall: " ^ Printexc.to_string ex) false);
  Nat_table.seed_hash 0x2545f491;
  let config = { Dao.from_cmdline = true; netvm_ip; our_ip = fw_ip; dns = ip "10.139.1.1"; dns2 = ip "10.139.1.2" } in
  let router =
    Dispatcher.create ~client_gso:false ~config ~clients:(Linux_netfront.now (Client_eth.create config))
      ~nat:(My_nat.create ~max_entries:500) ~uplink:None in
  Xs.answer := Lwt.pause;
  let ended = ref "" in
  Lwt.async (fun () ->
      Lwt.try_bind
        (fun () ->
           Dispatcher.wait_clients Mirage_mtime.elapsed_ns (fun _ -> Lwt.return (Error (`Msg "no dns"))) [] () router)
        (fun _ -> ended := "it returned"; Lwt.return_unit)
        (fun ex -> ended := Printexc.to_string ex; Lwt.return_unit));
  idle ();
  let served () = until 20. works in
  let connected () =
    dom0_makes_the_vif ();
    if not (served ()) then failwith "no first connection";
    pass 1. in
  each_in_turn "a client starts and closes its device once before it connects" ~before:ignore
    ~then_:(fun () -> closes := 1; dom0_makes_the_vif (); served ());
  each_in_turn "a client closes its device and comes back" ~before:connected ~then_:(fun () -> doing := `Close; served ());
  each_in_turn "dom0 takes a client's vif away" ~before:connected
    ~then_:(fun () -> doing := `Close; dom0_takes_it_away ());
  check (Printf.sprintf "the firewall goes on looking for clients %s" !ended) (!ended = "");
  exit (if !failures = 0 then 0 else 1)
