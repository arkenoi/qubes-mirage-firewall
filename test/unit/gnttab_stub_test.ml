(* mirage-xen's batched grant copy stubs, the real C built for the host
   (stubs/gnttab_host.c): a copy they refuse before the hypercall has the
   status mirage-xen's xen_os.mli gives it, GNTST_bad_copy_arg (-10),
   the same sign as the per-copy statuses Xen itself writes. And the end of
   a grant that the peer takes into use at that moment. *)
type ops = (char, Bigarray.int8_unsigned_elt, Bigarray.c_layout) Bigarray.Array1.t

external op_size : unit -> int = "mirage_xen_gnttab_batch_op_size" [@@noalloc]
external set_stub :
  ops -> int -> Io_page.t -> int -> int -> int -> int -> int -> bool -> int
  = "mirage_xen_gnttab_batch_set_bytecode" "mirage_xen_gnttab_batch_set_native"
  [@@noalloc]
external run_stub : ops -> int -> int = "mirage_xen_gnttab_batch_run" [@@noalloc]
external status_stub : ops -> int -> int = "mirage_xen_gnttab_batch_status" [@@noalloc]
external end_access : Io_page.t -> int -> int * bool * int = "gnttab_test_end_access"

let failures = ref 0
let check name ok =
  Printf.printf "%s %s\n%!" (if ok then "PASS" else "FAIL") name;
  if not ok then incr failures

let gntst_bad_copy_arg = -10
let gntst_general_error = -1

let () =
  let cap = 4 in
  let ops = Bigarray.Array1.create Bigarray.char Bigarray.c_layout (cap * op_size ()) in
  let page = Io_page.get 1 in
  let set ?(i = 0) ?(off = 0) ?(remote_off = 0) ?(len = 100) () =
    set_stub ops i page off 1 8 remote_off len true in
  check "batch_set: a copy in range is accepted" (set () = 0);
  check "batch_set: a copy within the page's last bytes is accepted" (set ~off:4000 ~len:96 () = 0);
  List.iter (fun (what, rc) ->
      check (Printf.sprintf "batch_set: %s is refused with GNTST_bad_copy_arg (got %d)" what rc)
        (rc = gntst_bad_copy_arg))
    [ "an index past the batch", set ~i:cap ();
      "a negative index", set ~i:(-1) ();
      "a negative length", set ~len:(-1) ();
      "a length over a page", set ~len:4097 ();
      "a negative remote offset", set ~remote_off:(-1) ();
      "a remote window past its page", set ~remote_off:4000 ~len:200 ();
      "a negative local offset", set ~off:(-1) ();
      "a local window past the buffer", set ~off:4000 ~len:200 () ];
  let rc = run_stub ops (cap + 1) in
  check (Printf.sprintf "batch_run: more copies than the batch holds is refused with GNTST_bad_copy_arg (got %d)" rc)
    (rc = gntst_bad_copy_arg);
  check "batch_run: no copies is no hypercall" (run_stub ops 0 = 0);
  check "batch_status: an index past the batch is GNTST_general_error"
    (status_stub ops cap = gntst_general_error);
  (* A grant is ended by a compare-and-exchange of its flags, which Xen
     changes as the peer begins and ends to use the page. If it is in use, the
     answer is no at once: the caller asks again later, and has not got the
     page back. Nothing else runs until there is an answer. *)
  let ended = 0 and granted = 1 (* GTF_permit_access *) and in_use = 1 lor 8 lor 16 in
  let end_beside what peer ok =
    let rounds, answer, flags = end_access page peer in
    check (Printf.sprintf "end_access: %s: %s after %d compare-and-exchanges, flags 0x%x" what
             (if answer then "ended" else "in use") rounds flags) (ok (rounds, answer, flags)) in
  end_beside "a page nobody uses" 0 (fun r -> r = (1, true, ended));
  end_beside "a page the peer has mapped" 1 (fun r -> r = (0, false, granted lor 8));
  end_beside "a page the peer maps at that moment" 2 (fun r -> r = (1, false, in_use));
  end_beside "flags that change every time" 3 (fun (rounds, answer, flags) ->
      rounds <= 100 && not answer && flags <> ended);
  if !failures > 0 then exit 1
