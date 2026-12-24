(** The [net] line: traffic, wake-ups and costs per minute (see netstat.ml). *)

type side = { rx_frames : int; rx_bytes : int; tx_frames : int; tx_bytes : int; wakes : int }

type t = {
  at : int64;
  uplink : side;
  clients : side;
  notifications : int;
  grant_copies : int;
  copy_hypercalls : int;
  waiting : int; (* bytes, now *)
  waiting_dropped : int;
  minor : int;
  major : int;
  memory_drops : int;
}

val take : now:int64 -> t
(** The totals since boot, at [now] (ns). *)

val line : prev:t -> cur:t -> nat:int * int * int -> string
(** The line for the interval between two [take]s. *)

val report : ?interval:int64 -> (unit -> int * int * int) -> 'a Lwt.t
(** [report nat_sizes] logs the line every [interval] (a minute), for ever. *)
