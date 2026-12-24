(* The firewall's agents towards dom0 (mirage-qubes, as patched in duniverse/,
   over vchans in memory), and what becomes of a detached thread's
   exception. *)

open Lwt.Infix
module DB = Agents.DB
module RExec = Agents.RExec
module V = Agents.Vchan_xen

let failures = ref 0

let check name ok fmt =
  Printf.ksprintf
    (fun s ->
      Printf.printf "%s %s: %s\n%!" (if ok then "PASS" else "FAIL") name s;
      if not ok then incr failures)
    fmt

let settle () =
  let rec go n = if n = 0 then Lwt.return_unit else Lwt.pause () >>= fun () -> go (n - 1) in
  Lwt_main.run (go 200)

let state p =
  match Lwt.state p with
  | Lwt.Return _ -> "ended"
  | Lwt.Sleep -> "goes on"
  | Lwt.Fail ex -> "failed with " ^ Printexc.to_string ex

(* what the firewall logged as an error *)
let errors = ref []

let () =
  Logs.set_level (Some Logs.Info);
  Logs.set_reporter
    { Logs.report =
        (fun _ level ~over k msgf ->
          msgf (fun ?header:_ ?tags:_ fmt ->
              Format.kasprintf
                (fun s ->
                  if level = Logs.Error then errors := s :: !errors;
                  over ();
                  k ())
                fmt)) }

(* An exception of a detached thread: 1000 of them within one minute are one
   line, which hides no other exception's, and out of memory still goes to
   Lwt's own hook. Texts that are new each time do not fill the log either. *)
let hook () =
  let ended = ref 0 in
  let saved = !Lwt.async_exception_hook in
  Lwt.async_exception_hook := Fw_utils.async_exception ~previous:(fun _ -> incr ended);
  errors := [];
  let detach ex = Lwt.async (fun () -> Lwt.pause () >>= fun () -> Lwt.fail ex) in
  for _ = 1 to 1000 do detach Not_found done;
  settle ();
  let lines = List.length !errors and ended_then = !ended in
  detach (Failure "another");
  settle ();
  let another = match !errors with s :: _ -> s | [] -> "" in
  for i = 1 to 1000 do detach (Failure (string_of_int i)) done;
  settle ();
  let many = List.length !errors in
  detach Out_of_memory;
  settle ();
  Lwt.async_exception_hook := saved;
  check "a detached thread's exception" (lines = 1 && ended_then = 0 && !ended = 1)
    "1000 of Not_found: %d lines, the firewall ended %d times; out of memory: %d times" lines ended_then !ended;
  check "another exception within that minute" (another = "a thread ended with Failure(\"another\") (0 more since the last such line)")
    "%S" another;
  check "1000 different exceptions" (many > 2 && many <= 12) "%d lines in all" many

let port n = match Vchan.Port.of_string n with Ok p -> p | Error (`Msg m) -> failwith m
let le32 n = let b = Bytes.create 4 in Bytes.set_int32_le b 0 (Int32.of_int n); Bytes.to_string b

let send flow s =
  Lwt.async (fun () -> V.write flow (Cstruct.of_string s) >|= ignore);
  settle ()

(* QubesDB: a connected firewall and dom0's end of its vchan *)
let qubesdb () =
  let server = V.server ~domid:1 ~port:(port "111") () in
  let db = DB.connect ~domid:0 () in
  settle ();
  let dom0 = Lwt_main.run server in
  let msg ty path data =
    Printf.sprintf "%c%s%s%s%s" (Char.chr ty) path
      (String.make (67 - String.length path) '\000')
      (le32 (String.length data)) data
  in
  send dom0 (msg 11 "/qubes-ip" "10.137.0.5");
  send dom0 (msg 11 "" "");
  (Lwt_main.run db, dom0, msg)

(* Without QubesDB no rule and no change of netvm is seen any more: the
   firewall has to notice that its listener ended. *)
let listener () =
  let db, dom0, msg = qubesdb () in
  send dom0 (msg 1 "/qubes-gateway" "10.137.0.1");
  let went_on = state (DB.listener db) in
  check "QubesDB: a change" (went_on = "goes on" && DB.read db "/qubes-gateway" = Some "10.137.0.1")
    "the listener %s, the gateway is %s" went_on (Option.value ~default:"not set" (DB.read db "/qubes-gateway"));
  let ended how =
    let db, dom0, msg = qubesdb () in
    how dom0 msg;
    settle ();
    not (Lwt.is_sleeping (DB.listener db))
  in
  let closed = ended (fun dom0 _ -> Lwt.async (fun () -> V.close dom0)) in
  let unexpected = ended (fun dom0 msg -> send dom0 (msg 5 "/x" "")) in
  check "QubesDB: its end" (closed && unexpected)
    "the listener tells: vchan closed %b, a message it should not get %b" closed unexpected

(* QubesDB's messages carry up to 3072 bytes *)
let qubesdb_length () =
  let db, dom0, msg = qubesdb () in
  let listener = DB.listener db in
  send dom0 (msg 1 "/longest" (String.make 3072 'x'));
  let longest = Option.map String.length (DB.read db "/longest") in
  let went_on = Lwt.is_sleeping listener in
  send dom0 (msg 1 "/longer" (String.make 3073 'x'));
  check "QubesDB: the length of a message" (longest = Some 3072 && went_on && not (Lwt.is_sleeping listener))
    "3072 bytes: %s; one more: %s" (if longest = Some 3072 && went_on then "taken" else "not taken")
    (if Lwt.is_sleeping listener then "waited for" else "refused")

(* ---- qrexec: dom0's end of the agent's vchan, and of each call's ---- *)

let qmsg ty body = le32 ty ^ le32 (String.length body) ^ body
let exec_cmdline = 0x200 and hello = qmsg 0x300 (le32 3)
let stdin = 0x190 and exit_code = 0x193 and terminated = 0x211

(* all that comes out of a vchan, until it ends *)
let collect flow =
  let b = Buffer.create 100 in
  let rec go () =
    V.read flow >>= function
    | Ok (`Data d) -> Buffer.add_string b (Cstruct.to_string d); go ()
    | _ -> Lwt.return_unit
  in
  Lwt.async go;
  b

let contains b s =
  let b = Buffer.contents b in
  let n = String.length s in
  let rec go i = i + n <= String.length b && (String.sub b i n = s || go (i + 1)) in
  go 0

(* what each command had on its stdin *)
let commands = ref []

let handler ~user:_ cmd flow =
  let rec go n =
    RExec.Flow.read flow >>= function
    | `Ok d -> go (n + String.length d)
    | `Eof -> commands := (String.length cmd, n) :: !commands; Lwt.return 0
  in
  go 0

let agent () =
  let agent = RExec.connect ~domid:0 () in
  settle ();
  let dom0 = Lwt_main.run (V.client ~domid:1 ~port:(port "512") ()) in
  let answers = collect dom0 in
  send dom0 hello;
  Lwt.async (fun () -> agent >>= fun agent -> RExec.listen agent ~handler ());
  settle ();
  (dom0, answers)

let next_port = ref 512

(* The domain [from] offers the vchan of a call, whose rings are [size] bytes
   and whose page [doctor] changes, and dom0 tells the firewall. *)
let call ?(from = 0) ?(size = 65536) ?(doctor = ignore) ?(cmd = "root:cmd\000") dom0 =
  incr next_port;
  let number = string_of_int !next_port in
  let server = V.server ~domid:1 ~port:(port number) ~read_size:size ~write_size:size () in
  settle ();
  let offered = Hashtbl.find V.Config.offered number in
  let page = Io_page.to_cstruct (Hashtbl.find V.Memory.shared (Int32.of_string offered.ring_ref)) in
  doctor page;
  let params = le32 from ^ le32 !next_port in
  let mapped = !V.Memory.mapped and allocated = Gc.allocated_bytes () in
  send dom0 (qmsg exec_cmdline (params ^ cmd));
  let allocated = Gc.allocated_bytes () -. allocated in
  (server, params, !V.Memory.mapped - mapped, allocated)

let connected server = match Lwt.state server with Lwt.Return flow -> Some flow | _ -> None

let qrexec () =
  let dom0, answers = agent () in
  (* a call from [from]: is it served, and does dom0 hear that it ended? *)
  let served ?size ?from () =
    commands := [];
    let server, params, mapped, _ = call ?size ?from dom0 in
    let code =
      match connected server with
      | None -> false
      | Some flow ->
          let out = collect flow in
          List.iter (send flow) [ hello; qmsg stdin "abc"; qmsg stdin "" ];
          contains out (qmsg exit_code (le32 0))
    in
    (code && !commands = [ (3, 3) ], mapped, contains answers (qmsg terminated params))
  in
  let sizes = [ 1024; 4096; 65536; 1 lsl 20 ] in
  let ok = List.filter (fun size -> let code, _, told = served ~size () in code && told) sizes in
  check "a command from dom0" (ok = sizes) "served over rings of %s bytes" (String.concat ", " (List.map string_of_int ok));
  let code, mapped, told = served ~from:7 () in
  let after, _, _ = served () in
  check "a command from another qube" ((not code) && mapped = 0 && told && after)
    "%s, %d of its pages mapped; dom0 hears that it ended: %b; dom0's next command is served: %b"
    (if code then "served" else "refused") mapped told after

(* The longest messages of the protocol pass, a longer one ends its call and
   nothing else. *)
let qrexec_length () =
  let dom0, answers = agent () in
  commands := [];
  let cmd = "root:" ^ String.make 65529 'c' ^ "\000" in
  let server, _, _, _ = call ~cmd dom0 in
  (match connected server with
   | None -> ()
   | Some flow ->
       let _ = collect flow in
       List.iter (send flow) [ hello; qmsg stdin (String.make 65536 'x'); qmsg stdin (String.make 65536 'y'); qmsg stdin "" ]);
  check "qrexec: the longest messages" (!commands = [ (65529, 131072) ]) "a command of %s bytes, %s on its stdin"
    (String.concat "," (List.map (fun (c, _) -> string_of_int c) !commands))
    (String.concat "," (List.map (fun (_, n) -> string_of_int n) !commands));
  List.iter
    (fun length ->
      let mapped = !V.Memory.mapped in
      let server, params, _, _ = call dom0 in
      let flow = Option.get (connected server) in
      send flow (hello ^ le32 stdin ^ le32 length);
      let ended = !V.Memory.mapped = mapped in
      let told = contains answers (qmsg terminated params) in
      let after, _, _, _ = call dom0 in
      check "qrexec: a message that is too long" (ended && told && (not (V.Memory.touched ())) && connected after <> None)
        "%d bytes: the call ended %b, dom0 hears it %b, its page is touched once it is unmapped %b, the next call is served %b" length
        ended told (V.Memory.touched ()) (connected after <> None))
    [ 65545; 0x7fffffff; -1 ]

(* The ring orders in the shared page are the word of the domain that offers
   it. *)
let ring_orders () =
  let dom0, answers = agent () in
  List.iter
    (fun (left, right) ->
      let doctor page = Cstruct.LE.set_uint16 page 16 left; Cstruct.LE.set_uint16 page 18 right in
      let _, params, mapped, allocated = call ~doctor dom0 in
      let told = contains answers (qmsg terminated params) in
      check "a vchan's ring orders" (mapped = 0 && told && allocated < 1e6)
        "%d and %d: %d pages still mapped, dom0 hears that the call ended %b, %.0f KB allocated" left right mapped told (allocated /. 1e3))
    [ (21, 12); (12, 33); (9, 10) ]

let () =
  hook ();
  listener ();
  qubesdb_length ();
  qrexec ();
  qrexec_length ();
  ring_orders ();
  if !failures > 0 then exit 1
