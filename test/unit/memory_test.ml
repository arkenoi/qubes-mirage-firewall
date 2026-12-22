(* Memory_pressure.checker: at most one full collection per interval while
   memory is short, and in between the last collection's verdict, unless
   free memory has fallen below half the threshold since. *)

let failures = ref 0
let check name ok =
  Printf.printf "%s %s\n%!" (if ok then "PASS" else "FAIL") name;
  if not ok then incr failures

let () =
  let clock = ref 0L and free = ref 50 and collections = ref 0 and frees = ref 0 in
  let stat () = { Xen_os.Memory.heap_words = 100; live_words = 100 - !free; stack_words = 0; free_words = !free } in
  let collect () = incr collections; free := !free + !frees in
  let c = Memory_pressure.checker ~fraction:20 ~interval:1_000_000_000L ~recheck:10_000_000L ~now:(fun () -> !clock) ~stat ~collect in
  check "memory: plenty free, no collection" (c () = `Ok && !collections = 0);
  free := 10; frees := 0;
  let v = List.init 1000 (fun _ -> c ()) in
  check "memory: short, one collection for 1000 packets in a second" (!collections = 1);
  check "memory: and they are dropped" (List.for_all (( = ) `Memory_critical) v);
  clock := 1_000_000_001L;
  ignore (c ());
  check "memory: a second later, another collection" (!collections = 2);
  frees := 0; free := 10;
  clock := 3_000_000_000L; frees := 15;
  check "memory: a collection that frees enough lets packets through" (c () = `Ok && !collections = 3);
  check "memory: drops counted" (!Memory_pressure.critical_drops = 1001);
  (* After a collection that freed enough, its verdict holds only while
     free memory stays above half the threshold. *)
  let clock = ref 0L and free = ref 10 and collections = ref 0 and frees = ref 15 in
  let stat () = { Xen_os.Memory.heap_words = 100; live_words = 100 - !free; stack_words = 0; free_words = !free } in
  let collect () = incr collections; free := !free + !frees in
  let c = Memory_pressure.checker ~fraction:20 ~interval:1_000_000_000L ~recheck:10_000_000L ~now:(fun () -> !clock) ~stat ~collect in
  check "memory floor: a collection frees enough" (c () = `Ok && !collections = 1);
  clock := 500_000_000L; free := 15;
  check "memory floor: above half the threshold, no collection, forwarded" (c () = `Ok && !collections = 1);
  clock := 900_000_000L; free := 1; frees := 0;
  let v = List.init 1000 (fun _ -> c ()) in
  check (Printf.sprintf "memory floor: below it, a collection within the second (%d)" !collections) (!collections = 2);
  check "memory floor: which freed nothing, so 1000 packets dropped" (List.for_all (( = ) `Memory_critical) v);
  clock := 2_000_000_000L; free := 10; frees := 15;
  check "memory floor: later, a collection that frees enough" (c () = `Ok && !collections = 3);
  clock := 2_001_000_000L; free := 5; frees := 0;
  check "memory floor: below it 1 ms on: dropped, no collection yet" (c () = `Memory_critical && !collections = 3);
  clock := 2_011_000_000L;
  check "memory floor: 10 ms on, another collection" (c () = `Memory_critical && !collections = 4);
  exit (if !failures = 0 then 0 else 1)
