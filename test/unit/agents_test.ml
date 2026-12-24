(* The firewall's agents towards dom0 (mirage-qubes, as patched in duniverse/,
   over vchans in memory), and what becomes of a detached thread's
   exception. *)

open Lwt.Infix
module DB = Agents.DB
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
   line, the next minute's first tells of the others, and out of memory still
   goes to Lwt's own hook. *)
let hook () =
  let ended = ref 0 in
  let saved = !Lwt.async_exception_hook in
  Lwt.async_exception_hook := Fw_utils.async_exception ~previous:(fun _ -> incr ended);
  errors := [];
  let detach ex = Lwt.async (fun () -> Lwt.pause () >>= fun () -> Lwt.fail ex) in
  for _ = 1 to 1000 do detach Not_found done;
  settle ();
  let lines = List.length !errors and ended_then = !ended in
  detach Out_of_memory;
  settle ();
  Lwt.async_exception_hook := saved;
  check "a detached thread's exception" (lines = 1 && ended_then = 0 && !ended = 1)
    "1000 of Not_found: %d lines, the firewall ended %d times; out of memory: %d times" lines ended_then !ended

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

let () =
  hook ();
  listener ();
  if !failures > 0 then exit 1
