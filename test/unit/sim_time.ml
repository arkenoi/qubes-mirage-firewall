(* Time as a test has it pass, for the programs that link sim_sleep and
   mirage-mtime.mock: Mirage_mtime reads this clock and Mirage_sleep's
   sleepers wait for it. Minutes go by in no time, and nothing depends on how
   fast the machine is. *)

let now = Mirage_mtime_set.now

type sleeper = { at : int64; wake : unit Lwt.u; mutable off : bool }

let sleepers : sleeper list ref = ref []

let sleep ns =
  let result, wake = Lwt.task () in
  let s = { at = Int64.add !now ns; wake; off = false } in
  sleepers := s :: !sleepers;
  Lwt.on_cancel result (fun () -> s.off <- true);
  result

(* how many wait for the time *)
let sleeping () =
  sleepers := List.filter (fun s -> not s.off) !sleepers;
  List.length !sleepers

let seconds s = Int64.of_float (s *. 1e9)

(* [s] seconds pass; [idle] does what there is to do at each moment *)
let pass ~idle s =
  let until = Int64.add !now (seconds s) in
  let rec go () =
    idle ();
    ignore (sleeping ());
    let due = List.filter (fun s -> s.at <= until) !sleepers in
    match List.sort (fun a b -> compare a.at b.at) due with
    | [] -> now := until
    | first :: _ ->
        sleepers := List.filter (fun s -> s != first) !sleepers;
        now := max !now first.at;
        Lwt.wakeup first.wake ();
        go () in
  go ()
