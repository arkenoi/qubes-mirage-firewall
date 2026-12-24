(* Memory_pressure.checker: while memory is short a packet is forwarded only
   behind a collection that has freed enough, the next one comes 10 ms after
   such a one and 100 ms after one that has not; and a compaction, more rarely,
   where a collection does not free enough. *)

let failures = ref 0
let check name ok =
  Printf.printf "%s %s\n%!" (if ok then "PASS" else "FAIL") name;
  if not ok then incr failures

let ms n = Int64.mul (Int64.of_int n) 1_000_000L

(* A clock, the percentage that is free, and how much a collection and a
   compaction free, all invented. *)
type world = { mutable clock : int64; mutable free : int; mutable collections : int; mutable compactions : int;
               mutable frees : int; mutable returns : int; mutable takes : int64;
               packet : unit -> [ `Ok | `Memory_critical ] }

let world () =
  let rec w = { clock = 0L; free = 50; collections = 0; compactions = 0; frees = 0; returns = 0; takes = 0L;
                packet = (fun () -> Lazy.force checker ()) }
  and checker = lazy (
    Memory_pressure.checker ~fraction:20 ~interval:(ms 100) ~recheck:(ms 10) ~compaction:(ms 1000)
      ~now:(fun () -> w.clock)
      ~stat:(fun () -> { Xen_os.Memory.heap_words = 100; live_words = 100 - w.free; stack_words = 0; free_words = w.free })
      ~collect:(fun () ->
        w.collections <- w.collections + 1; w.free <- w.free + w.frees; w.clock <- Int64.add w.clock w.takes)
      ~compact:(fun () -> w.compactions <- w.compactions + 1; w.free <- w.free + w.returns)) in
  w

let packets w n = List.init n (fun _ -> w.packet ())
let dropped = List.for_all (( = ) `Memory_critical)

let () =
  let w = world () in
  check "memory: plenty free, no collection" (w.packet () = `Ok && w.collections = 0);
  w.free <- 10;
  let v = packets w 1000 in
  check "memory: short, one collection for 1000 packets in 100 ms" (w.collections = 1);
  check "memory: and they are dropped" (dropped v);
  w.clock <- ms 101;
  ignore (w.packet ());
  check "memory: 100 ms later, another collection" (w.collections = 2);
  w.clock <- ms 300; w.frees <- 15;
  check "memory: a collection that frees enough lets packets through" (w.packet () = `Ok && w.collections = 3);
  check "memory: drops counted" (!Memory_pressure.critical_drops = 1001)

(* A collection that freed enough says nothing about the time when memory is
   short again. *)
let () =
  let w = world () in
  w.free <- 10; w.frees <- 15;
  check "memory again: a collection frees enough" (w.packet () = `Ok && w.collections = 1);
  w.clock <- ms 9; w.free <- 20; w.frees <- 0;
  check "memory again: at the limit 9 ms on: dropped, no collection yet" (w.packet () = `Memory_critical && w.collections = 1);
  w.free <- 21;
  check "memory again: above it, forwarded" (w.packet () = `Ok && w.collections = 1);
  w.clock <- ms 10; w.free <- 20; w.frees <- 1;
  check "memory again: at the limit 10 ms on, a collection that frees enough" (w.packet () = `Ok && w.collections = 2);
  w.clock <- ms 90; w.free <- 1; w.frees <- 0;
  let v = packets w 1000 in
  check (Printf.sprintf "memory again: below it, a collection within the 100 ms (%d)" w.collections) (w.collections = 3);
  check "memory again: which freed nothing, so 1000 packets dropped" (dropped v);
  w.clock <- ms 189; w.free <- 10; w.frees <- 15;
  check "memory again: 99 ms on: dropped, no collection yet" (w.packet () = `Memory_critical && w.collections = 3);
  w.clock <- ms 190;
  check "memory again: 100 ms on, a collection that frees enough" (w.packet () = `Ok && w.collections = 4);
  w.clock <- ms 201; w.free <- 5; w.frees <- 0;
  check "memory again: 11 ms on, another one, which does not" (w.packet () = `Memory_critical && w.collections = 5);
  w.clock <- ms 212;
  check "memory again: 11 ms on: dropped, no collection" (w.packet () = `Memory_critical && w.collections = 5)

(* A collection that takes longer than the 10 ms: the packets behind it do not
   get one each. *)
let () =
  let w = world () in
  w.free <- 10; w.frees <- 15; w.takes <- ms 30;
  ignore (w.packet ());
  w.free <- 5; w.frees <- 0;
  let v = packets w 100 in
  check (Printf.sprintf "memory again: 100 packets behind a collection of 30 ms, no other yet (%d)" (w.collections - 1))
    (dropped v && w.collections = 1);
  w.clock <- Int64.add w.clock (ms 10);
  check "memory again: 10 ms after its end, the next" (w.packet () = `Memory_critical && w.collections = 2)

(* What only a compaction gives back. *)
let () =
  let w = world () in
  w.free <- 10; w.frees <- 15; w.returns <- 40;
  check "memory compaction: none where a collection frees enough" (w.packet () = `Ok && w.compactions = 0);
  w.clock <- ms 200; w.free <- 5; w.frees <- 1;
  check "memory compaction: one where it does not, and packets pass" (w.packet () = `Ok && w.collections = 2 && w.compactions = 1);
  w.clock <- ms 300; w.free <- 5;
  let v = List.concat (List.init 90 (fun i -> w.clock <- ms (300 + (10 * i)); w.free <- 5; packets w 10)) in
  check (Printf.sprintf "memory compaction: short again, no second one within a second (%d collections)" (w.collections - 2))
    (dropped v && w.compactions = 1 && w.collections = 11);
  w.clock <- ms 1200; w.free <- 5;
  check "memory compaction: a second later, the next" (w.packet () = `Ok && w.compactions = 2)

(* What [forced] allocates to use up the collector's advance does not pile up:
   behind a compaction that has given most of the heap back they are 64 blocks,
   each of 1/150 of what is left. *)
external malloc_live : unit -> int = "malloc_live"

let () =
  let mb = 1 lsl 20 in
  let all = Array.init (160 * mb / 2000) (fun _ -> Bytes.create 2000) in
  let held = Sys.opaque_identity (Array.sub all 0 (8 * mb / 2000)) in
  let before = ref 0 in
  Memory_pressure.forced (fun () -> Gc.compact (); before := malloc_live ()) ();
  let more = malloc_live () - !before in
  ignore (Sys.opaque_identity held);
  check (Printf.sprintf "memory: behind a forced compaction, with 8 MB in use, %d KB more" (more / 1024)) (more < mb / 2)

(* The real collector, which has to go on by itself after a forced one: the
   heap was large, most of it is let go, and then the program replaces the
   blocks it holds, one after the other. *)
let () =
  let held = 20_000 in
  let cycles () = (Gc.quick_stat ()).Gc.major_collections in
  let cycles_after gc =
    let blocks = Array.init (10 * held) (fun _ -> Bytes.create 100) in
    let blocks = Sys.opaque_identity (Array.sub blocks 0 held) in
    gc ();
    let before = cycles () in
    for i = 1 to 10 * held do blocks.(i mod held) <- Bytes.create 100 done;
    ignore (Sys.opaque_identity blocks);
    cycles () - before in
  let settings = Gc.get () in
  List.iter (fun (name, gc) ->
      let without = cycles_after gc and forced = cycles_after (Memory_pressure.forced gc) in
      check (Printf.sprintf "memory: after %s the collector goes on: %d cycles for ten times the heap (%d without)" name forced without)
        (forced >= 3))
    [ ("a full collection", Gc.full_major); ("a compaction", Gc.compact) ];
  check "memory: the collector's settings are as before" (Gc.get () = settings);
  exit (if !failures = 0 then 0 else 1)
