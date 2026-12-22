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
   free enough, forwarded if it did - but forwarded only while free memory
   stays above half of [fraction]. Below that floor the earlier collection
   says nothing about now: collect again, at most once per [recheck], and
   drop in between. *)
let critical_drops = ref 0

let checker ~fraction ~interval ~recheck ~now ~stat ~collect =
  let above percent { Xen_os.Memory.free_words; heap_words; _ } =
    free_words * 100 > heap_words * percent
  in
  let floor = fraction / 2 in
  let last = ref None and verdict = ref `Ok in
  fun () ->
    let s = stat () in
    if above fraction s then `Ok
    else begin
      let t = now () in
      let since = match !last with Some l -> Int64.sub t l | None -> Int64.max_int in
      let v =
        if since >= interval || (!verdict = `Ok && since >= recheck && not (above floor s))
        then begin
          collect ();
          last := Some t;
          verdict := if above fraction (stat ()) then `Ok else `Memory_critical;
          !verdict
        end
        else
          match !verdict with
          | `Ok when not (above floor s) -> `Memory_critical
          | v -> v
      in
      (match v with `Memory_critical -> incr critical_drops | `Ok -> ());
      v
    end

let check_packet =
  checker ~fraction:20 ~interval:1_000_000_000L ~recheck:10_000_000L
    ~now:Mirage_mtime.elapsed_ns ~stat:Xen_os.Memory.quick_stat ~collect:Gc.full_major
