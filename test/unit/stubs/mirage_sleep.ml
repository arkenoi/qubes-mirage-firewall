(* Mirage_sleep over sim_time.ml's clock *)
type t = { time : int64; mutable canceled : bool; thread : unit Lwt.u }
let ns = Sim_time.sleep
let new_sleepers () = []
