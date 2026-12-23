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

(* Runs [gc] (Gc.full_major or Gc.compact) without the rest that OCaml's
   automatic collector takes afterwards. It compares the work it has done with
   what the program has allocated, and either of the two is three cycles of
   work in advance: no automatic slice runs until the program has allocated as
   much. In the meantime the buffers of the packets that come in pile up, and
   a firewall that is short of memory anyway runs out of it.

   So the advance is used up at once, by allocations whose only purpose is to
   be counted: with [custom_major_ratio] = 1 a bigarray of 1/150 of the heap
   counts as a whole cycle. The advance is 6 * before at most (three cycles
   that each mark and sweep the heap), and a cycle is 1.45 * after (at
   space_overhead = 120). A few blocks too many cost time, not memory.
   bound: 64 blocks of 1/150 of the heap each, garbage at once *)
let forced gc () =
  let heap_bytes () = (Gc.quick_stat ()).Gc.heap_words * (Sys.word_size / 8) in
  let before = heap_bytes () in
  gc ();
  let after = max 65536 (heap_bytes ()) in
  let settings = Gc.get () in
  Fun.protect
    ~finally:(fun () -> Gc.set settings)
    (fun () ->
      Gc.set { settings with Gc.custom_major_ratio = 1; custom_minor_max_size = 0 };
      try
        for _ = 1 to min 64 ((600 * before / (145 * after)) + 1) do
          ignore (Sys.opaque_identity (Bigarray.Array1.create Bigarray.char Bigarray.c_layout ((after / 150) + 1)))
        done
      with Out_of_memory -> ())

(* The check made for every forwarded packet. Below [fraction] percent of
   the heap free it used to run Gc.full_major for every packet (mirage-qubes'
   Misc.check_memory), so a firewall short of memory spent its time in
   full collections. A collection now runs at most once per [interval]; in
   between, a packet gets the verdict of the last one: dropped if it did not
   free enough, forwarded if it did - but forwarded only while free memory
   stays above half of [fraction]. Below that floor the earlier collection
   says nothing about now: collect again, at most once per [recheck], and
   drop in between.

   The memory looked at here is malloc's. What a collection frees in OCaml's
   heap stays with OCaml, and only a compaction gives it back: without one, a
   firewall whose heap had once grown too large went on dropping every packet
   although the heap was empty again. So where a collection does not free
   enough a compaction follows, at most once per [compaction]. *)
let critical_drops = ref 0

let checker ~fraction ~interval ~recheck ~compaction ~now ~stat ~collect ~compact =
  let above percent { Xen_os.Memory.free_words; heap_words; _ } =
    free_words * 100 > heap_words * percent
  in
  let floor = fraction / 2 in
  let last = ref None and compacted = ref None and verdict = ref `Ok in
  fun () ->
    let s = stat () in
    if above fraction s then `Ok
    else begin
      let t = now () in
      let since = function Some l -> Int64.sub t l | None -> Int64.max_int in
      let v =
        if
          since !last >= interval
          || (!verdict = `Ok && since !last >= recheck && not (above floor s))
        then begin
          collect ();
          if (not (above fraction (stat ()))) && since !compacted >= compaction then begin
            compact ();
            compacted := Some (now ())
          end;
          (* the time after it: a collection may take longer than [recheck] *)
          last := Some (now ());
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
  checker ~fraction:20 ~interval:100_000_000L ~recheck:10_000_000L ~compaction:1_000_000_000L
    ~now:Mirage_mtime.elapsed_ns ~stat:Xen_os.Memory.quick_stat ~collect:(forced Gc.full_major)
    ~compact:(forced Gc.compact)
