(* A stand-in for mirage-xen's Xen_os, for the unit tests: every simulated
   domain lives in this one process, with one grant table, event channels
   linked in pairs and Activations driven by a run queue that the test's main
   loop drains. Each hypervisor-mediated operation is counted per domain,
   since what it costs on Xen cannot be measured here. Xenstore is not
   simulated: Xs answers nothing. *)

module Stats = struct
  (* per-"domain" counters, indexed by the domain tag the bench sets *)
  type t = {
    mutable gnt_copy : int;        (* GNTTABOP_copy hypercalls *)
    mutable gnt_copy_bytes : int;
    mutable notify : int;          (* EVTCHNOP_send hypercalls *)
    mutable wakeups : int;         (* event deliveries that woke a waiter *)
    mutable grant_access : int;    (* grant-table writes, no hypercall *)
    mutable end_access : int;
  }
  let make () = { gnt_copy = 0; gnt_copy_bytes = 0; notify = 0; wakeups = 0;
                  grant_access = 0; end_access = 0 }
  let reset t = t.gnt_copy <- 0; t.gnt_copy_bytes <- 0; t.notify <- 0;
    t.wakeups <- 0; t.grant_access <- 0; t.end_access <- 0
  let ndom = 8
  let per_dom = Array.init ndom (fun _ -> make ())
  (* which simulated domain is running (set by the test) *)
  let current = ref 0
  let cur () = per_dom.(!current)
end

module Device_state = struct
  type state = Unknown | Initialising | InitWait | Initialised | Connected
             | Closing | Closed | Reconfiguring | Reconfigured
  let of_string = function
    | "1" -> Initialising | "2" -> InitWait | "3" -> Initialised | "4" -> Connected
    | "5" -> Closing | "6" -> Closed | "7" -> Reconfiguring | "8" -> Reconfigured
    | _ -> Unknown
  let to_string = function
    | Unknown -> "0" | Initialising -> "1" | InitWait -> "2" | Initialised -> "3"
    | Connected -> "4" | Closing -> "5" | Closed -> "6" | Reconfiguring -> "7"
    | Reconfigured -> "8"
  let prettyprint = to_string
end

module Eventchn = struct
  type handle = unit
  type t = int
  let to_int x = x
  let of_int x = x
  let init () = ()
  let close () = 0
  (* port -> peer port ; port -> owning domain tag *)
  let peer : (int, int) Hashtbl.t = Hashtbl.create 16
  let owner : (int, int) Hashtbl.t = Hashtbl.create 16
  let next = ref 1
  let fresh () = let p = !next in incr next; Hashtbl.replace owner p !Stats.current; p
  let bind_unbound_port () _remote = fresh ()
  let bind_interdomain () _domid remote =
    let p = fresh () in
    Hashtbl.replace peer p remote; Hashtbl.replace peer remote p; p
  let bind_dom_exc_virq () = fresh ()
  let unbind () _ = ()
  let unmask () _ = ()
  let is_valid _ = true
  (* set by Activations *)
  let deliver : (int -> unit) ref = ref (fun _ -> ())
  let notify () p =
    (Stats.cur ()).Stats.notify <- (Stats.cur ()).Stats.notify + 1;
    match Hashtbl.find_opt peer p with
    | Some q -> !deliver q
    | None -> ()
end

module Activations = struct
  type event = int
  let program_start = 0
  let counters : (int, int ref) Hashtbl.t = Hashtbl.create 16
  let waiters : (int, (int * event Lwt.u) list ref) Hashtbl.t = Hashtbl.create 16
  let counter p = match Hashtbl.find_opt counters p with
    | Some r -> r | None -> let r = ref 0 in Hashtbl.replace counters p r; r
  let wl p = match Hashtbl.find_opt waiters p with
    | Some r -> r | None -> let r = ref [] in Hashtbl.replace waiters p r; r
  (* Run queue of ports with a pending event, drained by the test's main loop
     (one delivery = one simulated vCPU wake-up of the owning domain). *)
  let runq : int Queue.t = Queue.create ()
  let queued : (int, unit) Hashtbl.t = Hashtbl.create 16
  let () = Eventchn.deliver := (fun q ->
      incr (counter q);
      if not (Hashtbl.mem queued q) then (Hashtbl.replace queued q (); Queue.push q runq))
  let after p ev =
    let c = !(counter p) in
    if c > ev then Lwt.return c
    else begin
      let t, u = Lwt.wait () in
      let l = wl p in l := (ev, u) :: !l; t
    end
  (* Deliver the pending event on [p]: wake whoever waits on it. Returns the
     owning domain tag. *)
  let deliver_one p =
    Hashtbl.remove queued p;
    let l = wl p in
    let ws = !l in
    l := [];
    let c = !(counter p) in
    List.iter (fun (ev, u) ->
        if c > ev then Lwt.wakeup u c else l := (ev, u) :: !l) ws;
    ws <> []
  let wait p = Lwt.map (fun _ -> ()) (after p !(counter p))
  let run () = ()
  let resume () = ()
  let dump () = ()
end

module Xen = struct
  module Gntref = struct
    type t = int
    let of_string s = match int_of_string_opt s with Some x -> Ok x | None -> Error (`Msg s)
    let to_string = string_of_int
    let pp = Fmt.int
    let to_int32 = Int32.of_int
    let of_int32 = Int32.to_int
  end
  let nr = 1 lsl 16
  let table : Io_page.t option array = Array.make nr None

  module Import = struct
    type t = { domid : int; ref : Gntref.t }
    module Local_mapping = struct
      type t = Io_page.t
      let to_buf x = x
      let unmap_exn _ = ()
      let unmap _ = Ok ()
    end
    let map_exn g ~writable:_ =
      match table.(g.ref) with Some p -> p | None -> failwith "fake map: no grant"
    let map g ~writable = try Ok (map_exn g ~writable) with Failure m -> Error (`Msg m)
    let mapv_exn _ ~writable:_ = failwith "mapv not faked"
    let mapv _ ~writable:_ = Error (`Msg "mapv not faked")
    let with_mapping g ~writable f =
      match map g ~writable with
      | Error _ as e -> Lwt.return e
      | Ok m -> Lwt.map (fun x -> Ok x) (f m)
    let count len =
      let s = Stats.cur () in
      s.Stats.gnt_copy <- s.Stats.gnt_copy + 1;
      s.Stats.gnt_copy_bytes <- s.Stats.gnt_copy_bytes + len
    let copy_from ~domid:_ ~gref ~src_off ~dst ~dst_off ~len =
      match table.(gref) with
      | None -> Error (`Msg "fake copy_from: no grant")
      | Some src ->
        count len;
        Cstruct.blit (Io_page.to_cstruct src) src_off (Io_page.to_cstruct dst) dst_off len;
        Ok ()
    let copy_to ~src ~src_off ~domid:_ ~gref ~dst_off ~len =
      match table.(gref) with
      | None -> Error (`Msg "fake copy_to: no grant")
      | Some dst ->
        count len;
        (* src_off is an offset into src's own bigarray view *)
        Cstruct.blit (Io_page.to_cstruct src) src_off (Io_page.to_cstruct dst) dst_off len;
        Ok ()
  end

  module Export = struct
    type t = { mutable refs : Gntref.t list; mapping : Io_page.t }
    let refs t = t.refs
    let mapping t = t.mapping
    let free_list : Gntref.t Queue.t = Queue.create ()
    let () = for i = 8 to nr - 1 do Queue.push i free_list done
    let put r = Queue.push r free_list
    let num_free_grants () = Queue.length free_list
    let get () = Lwt.return (Queue.pop free_list)
    let get_n n = Lwt.return (List.init n (fun _ -> Queue.pop free_list))
    let get_nonblock () = Queue.take_opt free_list
    let get_n_nonblock n = List.init n (fun _ -> Queue.pop free_list)
    let with_ref f = get () |> fun t -> Lwt.bind t (fun g -> Lwt.finalize (fun () -> f g) (fun () -> put g; Lwt.return_unit))
    let with_refs n f = Lwt.bind (get_n n) (fun gs -> Lwt.finalize (fun () -> f gs) (fun () -> List.iter put gs; Lwt.return_unit))
    let grant_access ~domid:_ ~writable:_ g page =
      if table.(g) <> None then Fmt.invalid_arg "Grant %d is already in use!" g;
      (Stats.cur ()).Stats.grant_access <- (Stats.cur ()).Stats.grant_access + 1;
      table.(g) <- Some page
    let try_end_access ~release_ref g =
      (Stats.cur ()).Stats.end_access <- (Stats.cur ()).Stats.end_access + 1;
      table.(g) <- None; if release_ref then put g; Ok ()
    let end_access ~release_ref g = ignore (try_end_access ~release_ref g); Lwt.return_unit
    let share_pages_exn ~domid ~count ~writable =
      let block = Io_page.get count in
      let pages = Io_page.to_pages block in
      let refs = List.map (fun p -> let g = Queue.pop free_list in grant_access ~domid ~writable g p; g) pages in
      { refs; mapping = block }
    let share_pages ~domid ~count ~writable = try Ok (share_pages_exn ~domid ~count ~writable) with e -> Error (`Msg (Printexc.to_string e))
    let try_unshare ~release_refs t = List.iter (fun g -> ignore (try_end_access ~release_ref:release_refs g)) t.refs; t.refs <- []; Ok ()
    let unshare ~release_refs t = ignore (try_unshare ~release_refs t); Lwt.return_unit
    let with_grant ~domid ~writable gnt page fn =
      grant_access ~domid ~writable gnt page;
      Lwt.finalize fn (fun () -> end_access ~release_ref:false gnt)
    let with_grants ~domid ~writable gnts pages fn =
      List.iter2 (grant_access ~domid ~writable) gnts pages;
      Lwt.finalize fn (fun () -> Lwt_list.iter_s (end_access ~release_ref:false) gnts)
  end
end

module Memory = struct
  type stat = { heap_words : int; live_words : int; stack_words : int; free_words : int }
  let quick_stat () = { heap_words = 4_000_000; live_words = 1_000_000; stack_words = 0; free_words = 3_000_000 }
  let stat = quick_stat
  let trim () = ()
end

(* Xenstore is out of the tests' scope: anything that reaches it fails. *)
module Xs = struct
  type client = unit
  type handle = unit
  let no () = Lwt.fail_with "xenstore is not simulated"
  let make () = no ()
  let immediate () _ = no ()
  let transaction () _ = no ()
  let wait () _ = no ()
  let directory () _ = no ()
  let read () _ = no ()
  let write () _ _ = no ()
  let rm () _ = no ()
end
