(* The simulated domains of the replay tests, run by turns: what each costs,
   as pipeline.exe counts it. *)

module St = Xen_os.Stats
module A = Xen_os.Activations

let now () = Mtime_clock.elapsed_ns ()
let t_ns = Array.make St.ndom 0L
let mw = Array.make St.ndom 0. (* minor words *)
let deliveries = Array.make St.ndom 0 (* events that woke a waiter *)

let reset_acct () =
  Array.fill t_ns 0 St.ndom 0L; Array.fill mw 0 St.ndom 0.; Array.fill deliveries 0 St.ndom 0;
  Array.iter St.reset St.per_dom

let timed d f =
  St.current := d;
  let w0 = Gc.minor_words () in
  let t0 = now () in
  let r = f () in
  t_ns.(d) <- Int64.add t_ns.(d) (Int64.sub (now ()) t0);
  mw.(d) <- mw.(d) +. (Gc.minor_words () -. w0);
  r

(* deliver every event pending, and those that causes; and what waits for
   the next turn of the main loop (Lwt.pause), as mirage-xen's main.ml does *)
let rec run_until_idle () =
  let n = ref 0 in
  while not (Queue.is_empty A.runq) do
    incr n;
    if !n > 1_000_000 then failwith "runaway: the domains keep notifying each other";
    let p = Queue.pop A.runq in
    let d = Hashtbl.find Xen_os.Eventchn.owner p in
    if timed d (fun () -> A.deliver_one p) then deliveries.(d) <- deliveries.(d) + 1
  done;
  if Lwt.paused_count () > 0 then begin
    St.current := 1; (* only the firewall pauses; what it then shares is its own *)
    Lwt.wakeup_paused ();
    run_until_idle ()
  end
