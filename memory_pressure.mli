(* Copyright (C) 2015, Thomas Leonard <thomas.leonard@unikernel.com>
   See the README file for details. *)

val init : unit -> unit
(** Write current memory usage information to XenStore. *)

val status : unit -> [ `Ok | `Memory_critical ]
(** Check the memory situation. If we're running low, do a GC (work-around for
    http://caml.inria.fr/mantis/view.php?id=7100 and OCaml GC needing to malloc
    extra space to run finalisers). Returns [`Memory_critical] if memory is
    still low - caller should take action to reduce memory use. After GC,
    updates meminfo in XenStore. *)

val check_packet : unit -> [ `Ok | `Memory_critical ]
(** The check for each forwarded packet: [`Memory_critical] (drop it) when
    less than 20% of the heap is free and a full collection did not free
    more. The collection runs at most ten times a second, and where it does
    not free enough a compaction follows, at most once a second. In between,
    a packet gets the verdict of the last one, except that below 10% free a
    verdict to forward is not reused: another collection runs, at most once
    every 10 ms, and packets are dropped in between. *)

val critical_drops : int ref
(** Packets [check_packet] condemned. *)

val forced : (unit -> unit) -> unit -> unit
(** [forced gc ()] runs [gc], [Gc.full_major] or [Gc.compact], and sees to it
    that OCaml's automatic collector goes on right after it. For the tests. *)

val checker :
  fraction:int ->
  interval:int64 ->
  recheck:int64 ->
  compaction:int64 ->
  now:(unit -> int64) ->
  stat:(unit -> Xen_os.Memory.stat) ->
  collect:(unit -> unit) ->
  compact:(unit -> unit) ->
  unit ->
  [ `Ok | `Memory_critical ]
(** [check_packet] with its parameters, for the tests. *)
