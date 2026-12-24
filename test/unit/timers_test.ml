(* mirage-xen's main loop and its timers (main.ml, time.ml), as patched in
   duniverse/, over a clock of the test's (stubs/timers_host.c). *)
open Lwt.Infix

external now : unit -> int64 = "caml_get_monotonic_time"
(* an event is pending at each of the next [n] turns of the loop *)
external busy : int -> unit = "timers_test_busy" [@@noalloc]

let failures = ref 0
let check name ok =
  Printf.printf "%s %s\n%!" (if ok then "PASS" else "FAIL") name;
  if not ok then incr failures

let ms n = Int64.mul (Int64.of_int n) 1_000_000L
let since t0 = Int64.to_float (Int64.sub (now ()) t0) /. 1e9
let run = Timers.Main.run
let entries () = Timers.Time.(SleepQueue.length sleep_queue)

(* A sleep of 5 s, and one of 3 s started when it ends, while the loop always
   has something to do for 20 s *)
let two_sleeps name others =
  let t0 = now () in
  let first = ref 0. and second = ref 0. in
  let sleeps =
    Mirage_sleep.ns (ms 5000) >>= fun () -> first := since t0;
    Mirage_sleep.ns (ms 3000) >|= fun () -> second := since t0 in
  run (Lwt.join [ sleeps; others t0 ]);
  check (Printf.sprintf "%s: a sleep of 5 s ends after %.3f s, the 3 s after it at %.3f s" name !first !second)
    (!first >= 5. && !first < 5.01 && !second >= 8. && !second < 8.02)

let () =
  two_sleeps "nothing else to do" (fun _ -> Lwt.return_unit);
  busy 20_000;
  two_sleeps "an event at every turn" (fun _ -> Lwt.return_unit);
  busy 0;
  two_sleeps "a thread that pauses at every turn" (fun t0 ->
      let rec spin () = if since t0 >= 20. then Lwt.return_unit else Lwt.pause () >>= spin in
      spin ());

  (* The timeout of an answer that came in time is cancelled, long before its
     hour is over. *)
  let most = ref 0 in
  let sleeping = Mirage_sleep.ns (ms 1_800_000) in
  let rec answers n =
    if n = 0 then Lwt.return_unit
    else begin
      for _ = 1 to 50 do
        let answer, u = Lwt.wait () in
        let p = Lwt.pick [ answer; Mirage_sleep.ns (ms 3_600_000) ] in
        Lwt.wakeup u (); assert (Lwt.state p = Lwt.Return ())
      done;
      let late = List.init 50 (fun _ -> Mirage_sleep.ns (ms 3_600_000)) in
      Mirage_sleep.ns (ms 1) >>= fun () ->
      (* these the loop has seen *)
      List.iter Lwt.cancel late;
      most := max !most (entries ());
      answers (n - 1)
    end in
  run (answers 2000);
  check (Printf.sprintf "200,000 timeouts cancelled: at most %d sleepers kept" !most) (!most <= 1200);
  Lwt.cancel sleeping;

  (* Every sleeper that is not cancelled wakes up, once, at its time and not
     before, whatever else is thrown out. *)
  Random.init 1;
  let wrong = ref 0 and woken = ref 0 and cancelled = ref 0 and expected = ref 0 in
  let rec start n acc =
    if n = 0 then Lwt.join acc
    else begin
      let d = 1 + Random.int 60_000 in
      let due = Int64.add (now ()) (ms d) in
      let p = Mirage_sleep.ns (ms d) in
      let p' = p >|= fun () ->
        incr woken;
        let late = Int64.sub (now ()) due in
        if late < 0L || late > ms 3 then incr wrong in
      let acc =
        if Random.int 4 = 0 then begin incr expected; p' :: acc end
        else begin
          let after = Random.int d in
          let stop = Mirage_sleep.ns (ms after) >|= fun () ->
            if Lwt.is_sleeping p then begin incr cancelled; Lwt.cancel p end else incr expected in
          stop :: acc
        end in
      if n mod 10 = 0 then Lwt.pause () >>= fun () -> start (n - 1) acc else start (n - 1) acc
    end in
  run (start 40_000 []);
  check (Printf.sprintf "40,000 sleepers of up to a minute, %d cancelled: %d of the others woken, %d not at their time"
           !cancelled !woken !wrong)
    (!wrong = 0 && !woken = !expected && !cancelled + !expected = 40_000 && !cancelled > 10_000);
  exit (if !failures = 0 then 0 else 1)
