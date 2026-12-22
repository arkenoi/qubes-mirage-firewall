(* Copyright (C) 2015, Thomas Leonard <thomas.leonard@unikernel.com>
   See the README file for details. *)

let src = Logs.Src.create "memory_pressure" ~doc:"Memory pressure monitor"

module Log = (val Logs.src_log src : Logs.LOG)

let fraction_free stats =
  let { Xen_os.Memory.free_words; heap_words; _ } = stats in
  float free_words /. float heap_words

let init () = Gc.full_major ()

let status () =
  let stats = Xen_os.Memory.quick_stat () in
  if fraction_free stats > 0.5 then `Ok
  else (
    Gc.full_major ();
    Xen_os.Memory.trim ();
    let stats = Xen_os.Memory.quick_stat () in
    if fraction_free stats < 0.6 then `Memory_critical else `Ok)

(* The check made for every forwarded packet. Below [fraction] percent of
   the heap free it used to run Gc.full_major for every packet (mirage-qubes'
   Misc.check_memory), so a firewall short of memory spent its time in
   full collections. A collection now runs at most once per [interval]; in
   between, a packet gets the verdict of the last one: dropped if it did not
   free enough, forwarded if it did. *)
let critical_drops = ref 0

let checker ~fraction ~interval ~now ~stat ~collect =
  let enough () =
    let { Xen_os.Memory.free_words; heap_words; _ } = stat () in
    free_words * 100 > heap_words * fraction
  in
  let last = ref None and verdict = ref `Ok in
  fun () ->
    if enough () then `Ok
    else begin
      (match !last with
       | Some t when Int64.sub (now ()) t < interval -> ()
       | _ ->
           collect ();
           last := Some (now ());
           verdict := if enough () then `Ok else `Memory_critical);
      (match !verdict with `Memory_critical -> incr critical_drops | `Ok -> ());
      !verdict
    end

let check_packet =
  checker ~fraction:20 ~interval:1_000_000_000L ~now:Mirage_mtime.elapsed_ns
    ~stat:Xen_os.Memory.quick_stat ~collect:Gc.full_major
