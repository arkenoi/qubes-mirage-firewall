(* Memory_pressure.checker: at most one full collection per interval while
   memory is short, and in between the last collection's verdict. *)

let failures = ref 0
let check name ok =
  Printf.printf "%s %s\n%!" (if ok then "PASS" else "FAIL") name;
  if not ok then incr failures

let () =
  let clock = ref 0L and free = ref 50 and collections = ref 0 and frees = ref 0 in
  let stat () = { Xen_os.Memory.heap_words = 100; live_words = 100 - !free; stack_words = 0; free_words = !free } in
  let collect () = incr collections; free := !free + !frees in
  let c = Memory_pressure.checker ~fraction:20 ~interval:1_000_000_000L ~now:(fun () -> !clock) ~stat ~collect in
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
  exit (if !failures = 0 then 0 else 1)
