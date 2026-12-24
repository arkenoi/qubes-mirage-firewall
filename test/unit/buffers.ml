(* The buffers of frames, which malloc gives and only a collection gives back:
   how many the firewall ([dom]) makes while [f] runs, of how many bytes in all.
   Those the test's own peers make are left out, and the blocks that
   memory_pressure.ml makes behind a collection to use up the collector's
   advance. *)
let of_the_check (a : Gc.Memprof.allocation) =
  match Printexc.backtrace_slots a.callstack with
  | None -> false
  | Some slots ->
      Array.exists (fun slot ->
          match Printexc.Slot.location slot with
          | Some at -> Filename.basename at.filename = "memory_pressure.ml"
          | None -> false) slots

let made ?(dom = 1) f =
  let n = ref 0 and bytes = ref 0 in
  let seen (a : Gc.Memprof.allocation) =
    if a.source = Gc.Memprof.Custom && !Xen_os.Stats.current = dom && not (of_the_check a) then begin
      incr n;
      bytes := !bytes + (a.size * (Sys.word_size / 8))
    end;
    None in
  let all = Gc.Memprof.start ~sampling_rate:1. ~callstack_size:5
      { Gc.Memprof.null_tracker with alloc_minor = seen; alloc_major = seen } in
  Fun.protect f ~finally:(fun () -> Gc.Memprof.stop (); Gc.Memprof.discard all);
  (!n, !bytes)
