(* A stand-in for mirage-xen's Xen_os, for the unit tests: every simulated
   domain lives in this one process, with one grant table, event channels
   linked in pairs and Activations driven by a run queue that the test's main
   loop drains. Each hypervisor-mediated operation is counted per domain,
   since what it costs on Xen cannot be measured here. Xenstore is one
   table of paths, empty unless a test fills it. *)

module Stats = struct
  (* per-"domain" counters, indexed by the domain tag the bench sets *)
  type t = {
    mutable gnt_copy : int;        (* grant copy operations *)
    mutable gnt_copy_calls : int;  (* GNTTABOP_copy hypercalls, each any number of them *)
    mutable gnt_copy_bytes : int;
    mutable notify : int;          (* EVTCHNOP_send hypercalls *)
    mutable wakeups : int;         (* event deliveries that woke a waiter *)
    mutable grant_access : int;    (* grant-table writes, no hypercall *)
    mutable end_access : int;
  }
  let make () = { gnt_copy = 0; gnt_copy_calls = 0; gnt_copy_bytes = 0; notify = 0; wakeups = 0;
                  grant_access = 0; end_access = 0 }
  let reset t = t.gnt_copy <- 0; t.gnt_copy_calls <- 0; t.gnt_copy_bytes <- 0; t.notify <- 0;
    t.wakeups <- 0; t.grant_access <- 0; t.end_access <- 0
  let ndom = 128
  let per_dom = Array.init ndom (fun _ -> make ())
  (* which simulated domain is running (set by the test) *)
  let current = ref 0
  let cur () = per_dom.(!current)
  (* a grant reference whose copies fail (GNTST_general_error), or -1 *)
  let fail_gref = ref (-1)
  (* the end_access calls to let through before one waits for
     [end_access_gate], as for a grant the peer still has mapped; -1 none *)
  let end_access_after = ref (-1)
  let end_access_gate = ref Lwt.return_unit
  (* what whoever wants a free grant reference waits for, as when all are in
     use *)
  let free_gate = ref Lwt.return_unit
  (* what is held of the hypervisor in all: pages of others mapped, and
     event channels bound to another domain's *)
  let mapped = ref 0
  let bound = ref 0
  (* and event channels offered to another domain *)
  let offered = ref 0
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
  let unbound : (int, unit) Hashtbl.t = Hashtbl.create 16
  let bind_unbound_port () _remote = let p = fresh () in incr Stats.offered; Hashtbl.replace unbound p (); p
  let bind_interdomain () _domid remote =
    let p = fresh () in
    incr Stats.bound;
    Hashtbl.replace peer p remote; Hashtbl.replace peer remote p; p
  let bind_dom_exc_virq () = fresh ()
  let unbind () p =
    if Hashtbl.mem unbound p then (Hashtbl.remove unbound p; decr Stats.offered) else decr Stats.bound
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
  let waiters : (int, (int * event Lwt.t * event Lwt.u) list ref) Hashtbl.t = Hashtbl.create 16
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
      let t, u = Lwt.task () in (* can be cancelled, as mirage-xen's *)
      let l = wl p in l := (ev, t, u) :: !l; t
    end
  (* how many wait for an event on [p]; a wait that was taken back stays in
     the list until the next one *)
  let waiting p = List.length (List.filter (fun (_, t, _) -> Lwt.is_sleeping t) !(wl p))
  (* Deliver the pending event on [p]: wake whoever waits on it. Returns the
     owning domain tag. *)
  let deliver_one p =
    Hashtbl.remove queued p;
    let l = wl p in
    let ws = !l in
    l := [];
    let c = !(counter p) in
    List.iter (fun (ev, t, u) ->
        if c > ev then Lwt.wakeup u c else l := (ev, t, u) :: !l) ws;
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
  (* any 32 bits can stand in a slot where a grant reference is read *)
  let granted g = if g < 0 || g >= nr then None else table.(g)

  module Import = struct
    type t = { domid : int; ref : Gntref.t }
    module Local_mapping = struct
      type t = Io_page.t
      let to_buf x = x
      let unmap_exn _ = decr Stats.mapped
      let unmap m = unmap_exn m; Ok ()
    end
    let map_exn g ~writable:_ =
      match granted g.ref with Some p -> incr Stats.mapped; p | None -> failwith "fake map: no grant"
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
    let call () = let s = Stats.cur () in s.Stats.gnt_copy_calls <- s.Stats.gnt_copy_calls + 1
    let copy_from ~domid:_ ~gref ~src_off ~dst ~dst_off ~len =
      call ();
      match granted gref with
      | None -> Error (`Msg "fake copy_from: no grant")
      | Some _ when gref = !Stats.fail_gref -> Error (`Msg "fake copy_from: failed")
      | Some src ->
        count len;
        Cstruct.blit (Io_page.to_cstruct src) src_off (Io_page.to_cstruct dst) dst_off len;
        Ok ()
    let copy_to ~src ~src_off ~domid:_ ~gref ~dst_off ~len =
      call ();
      match granted gref with
      | None -> Error (`Msg "fake copy_to: no grant")
      | Some _ when gref = !Stats.fail_gref -> Error (`Msg "fake copy_to: failed")
      | Some dst ->
        count len;
        (* src_off is an offset into src's own bigarray view *)
        Cstruct.blit (Io_page.to_cstruct src) src_off (Io_page.to_cstruct dst) dst_off len;
        Ok ()

    (* mirage-xen's Import.Batch (patches/mirage-xen): the copies are made
       when [run] is, one hypercall for them all, each with its status:
       0, GNTST_bad_copy_arg (-10) for arguments the stub refuses,
       GNTST_bad_gntref (-3) for no grant, GNTST_general_error (-1) for
       Stats.fail_gref. *)
    module Batch = struct
      type t = {
        local : Io_page.t array; local_off : int array; gref : int array; remote_off : int array;
        len : int array; to_remote : bool array; status : int array; pending : bool array;
        none : Io_page.t; mutable n : int; mutable hypercalls : int;
      }
      let create c =
        let none = Io_page.get 1 in
        { local = Array.make c none; local_off = Array.make c 0; gref = Array.make c 0;
          remote_off = Array.make c 0; len = Array.make c 0; to_remote = Array.make c false;
          status = Array.make c 0; pending = Array.make c false; none; n = 0; hypercalls = 0 }
      let capacity t = Array.length t.status
      let length t = t.n
      let hypercalls t = t.hypercalls
      let add t (page : Io_page.t) off ~gref ~remote_off ~len ~to_remote =
        let k = t.n in
        if k >= capacity t then invalid_arg "Batch: full";
        let ok = len >= 0 && remote_off >= 0 && off >= 0 && len <= 4096 && remote_off + len <= 4096
                 && off + len <= Bigarray.Array1.dim (page :> Cstruct.buffer) && (off land 4095) + len <= 4096 in
        t.local.(k) <- page; t.local_off.(k) <- off; t.gref.(k) <- gref; t.remote_off.(k) <- remote_off;
        t.len.(k) <- len; t.to_remote.(k) <- to_remote;
        t.status.(k) <- (if ok then 0 else -10); t.pending.(k) <- ok;
        t.n <- k + 1; k
      let copy_to t ~src ~src_off ~domid:_ ~gref ~dst_off ~len =
        add t src src_off ~gref ~remote_off:dst_off ~len ~to_remote:true
      let copy_from t ~domid:_ ~gref ~src_off ~dst ~dst_off ~len =
        add t dst dst_off ~gref ~remote_off:src_off ~len ~to_remote:false
      let run t =
        let any = ref false in
        for k = 0 to t.n - 1 do
          if t.pending.(k) then begin
            any := true;
            t.pending.(k) <- false;
            let g = t.gref.(k) in
            t.status.(k) <-
              (match granted g with
               | None -> -3
               | Some _ when g = !Stats.fail_gref -> -1
               | Some remote ->
                 count t.len.(k);
                 let l = Io_page.to_cstruct t.local.(k) and r = Io_page.to_cstruct remote in
                 if t.to_remote.(k) then Cstruct.blit l t.local_off.(k) r t.remote_off.(k) t.len.(k)
                 else Cstruct.blit r t.remote_off.(k) l t.local_off.(k) t.len.(k);
                 0)
          end
        done;
        if !any then (call (); t.hypercalls <- t.hypercalls + 1)
      let status t k = if k < 0 || k >= t.n then invalid_arg "Batch.status"; t.status.(k)
      let clear t = Array.fill t.local 0 t.n t.none; t.n <- 0
    end
  end

  module Export = struct
    type t = { mutable refs : Gntref.t list; mapping : Io_page.t }
    let refs t = t.refs
    let mapping t = t.mapping
    let free_list : Gntref.t Queue.t = Queue.create ()
    let () = for i = 8 to nr - 1 do Queue.push i free_list done
    let put r = Queue.push r free_list
    let num_free_grants () = Queue.length free_list
    let get () =
      if Lwt.is_sleeping !Stats.free_gate then Lwt.map (fun () -> Queue.pop free_list) !Stats.free_gate
      else Lwt.return (Queue.pop free_list)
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
    let end_access ~release_ref g =
      if !Stats.end_access_after = 0 then begin
        Stats.end_access_after := -1;
        Lwt.map (fun () -> ignore (try_end_access ~release_ref g)) !Stats.end_access_gate
      end else begin
        if !Stats.end_access_after > 0 then decr Stats.end_access_after;
        ignore (try_end_access ~release_ref g); Lwt.return_unit
      end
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
  let is ~free = { heap_words = 4_000_000; live_words = 4_000_000 - free; stack_words = 0; free_words = free }
  let now = ref (is ~free:3_000_000) (* a test can make memory short *)
  let refuse = ref (fun (_ : int) -> false) (* and refuse the library a buffer of so many bytes: netif_head.ml *)
  let refuse_page = ref (fun () -> false) (* or a page *)
  let quick_stat () = !now
  let stat = quick_stat
  let trim () = ()
end

(* Xenstore: one table for every domain, each path as its reader spells it
   (a client's own directory is relative, "device/vif/0"). No permissions;
   [wait] looks again after every write, whatever was written. *)
module Xs = struct
  type client = unit
  (* What a transaction reads is as it was at its start, and what it writes
     takes effect at its end, all at once. If the store has changed meanwhile
     it is run again from the start, as xenstored and its client do. *)
  type transaction = { copy : (string, string) Hashtbl.t; mutable does : (unit -> unit) list }
  type handle = transaction option  (* None: outside one *)
  let store : (string, string) Hashtbl.t = Hashtbl.create 16
  let changed : unit Lwt_condition.t ref = ref (Lwt_condition.create ())
  (* how many changes there were: one that comes while a wait looks is not
     lost, as xenstored keeps a watch's event until it is taken *)
  let changes = ref 0
  let something_changed () = incr changes; Lwt_condition.broadcast !changed ()
  (* the waits that go on: each has a watch of its own in xenstored *)
  let waits = ref 0
  (* what an answer from xenstored waits for *)
  let answer = ref (fun () -> Lwt.return_unit)
  (* the paths we may not read: a dead domain's, on Xen *)
  let denied = ref (fun (_ : string) -> false)
  (* a test can have any write refused, as at the end of our quota, any read,
     as of an xenstored in trouble, and any transaction, at its start or at its
     end *)
  let refuse_write = ref (fun () -> false)
  let refuse_read = ref (fun () -> false)
  let refuse_transaction = ref (fun () -> false)
  (* told of each write *)
  let on_write = ref (fun (_ : string) (_ : string) -> ())
  (* empty again, and nobody waits for a change of the one there was *)
  let reset () = Hashtbl.reset store; changed := Lwt_condition.create (); waits := 0
  let make () = Lwt.return_unit
  let immediate () f = f None
  (* a request that is out is answered, whoever lost interest *)
  let answered f =
    match !answer () with
    | p when Lwt.state p = Lwt.Return () -> f ()
    | p -> Lwt.bind (Lwt.no_cancel p) f
  (* a test can have something happen just before a node is read, or the names
     under one are *)
  let on_read = ref (fun (_ : string) -> ())
  let on_directory = ref (fun (_ : string) -> ())
  let seen_by = function None -> store | Some t -> t.copy
  let read (h : handle) path =
    answered @@ fun () ->
    !on_read path;
    if !denied path then Lwt.fail (Xs_protocol.Error "EACCES")
    else if !refuse_read () then Lwt.fail (Xs_protocol.Error "EIO") else
    match Hashtbl.find_opt (seen_by h) path with
    | Some v -> Lwt.return v
    | None -> Lwt.fail (Xs_protocol.Enoent path)
  let writes path v =
    Hashtbl.replace store path v;
    !on_write path v;
    something_changed ()
  (* a node goes with what is under it *)
  let take_out nodes path =
    let under = path ^ "/" in
    Hashtbl.filter_map_inplace (fun k v ->
        if k = path || String.starts_with ~prefix:under k then None else Some v) nodes
  let removes path = take_out store path; something_changed ()
  let changes_it (h : handle) in_copy at_last =
    answered @@ fun () ->
    if !refuse_write () then Lwt.fail (Xs_protocol.Error "EQUOTA") else begin
      (match h with
       | None -> at_last ()
       | Some t -> in_copy t.copy; t.does <- at_last :: t.does);
      Lwt.return_unit
    end
  let write h path v = changes_it h (fun nodes -> Hashtbl.replace nodes path v) (fun () -> writes path v)
  let rm h path = changes_it h (fun nodes -> take_out nodes path) (fun () -> removes path)
  (* One whose function raises ends as well, changes nothing and raises that
     (patches/ocaml-xenstore; xs_test.ml tries it with the real client). *)
  let transaction () f =
    let open Lwt.Infix in
    let answered f =
      answered (fun () -> if !refuse_transaction () then Lwt.fail (Xs_protocol.Error "EIO") else f ()) in
    let rec again () =
      answered (fun () -> Lwt.return ({ copy = Hashtbl.copy store; does = [] }, !changes)) >>= fun (t, seen) ->
      Lwt.try_bind (fun () -> f (Some t))
        (fun x ->
           answered (fun () ->
               if !changes <> seen then Lwt.return_none
               else (List.iter (fun does -> does ()) (List.rev t.does); Lwt.return_some x)))
        (fun ex -> Lwt.catch (fun () -> answered Lwt.return) (fun _ -> Lwt.return_unit) >>= fun () -> Lwt.fail ex)
      >>= function
      | Some x -> Lwt.return x
      | None -> again () in
    again ()
  (* as Xs_client_lwt's: whoever cancels it is told at once, and the watch
     goes once the function that is running has ended *)
  let wait () f =
    let open Lwt.Infix in
    let result, wakener = Lwt.task () in
    let off = ref false in
    Lwt.on_cancel result (fun () -> off := true; Lwt.async (fun () -> Lwt.pause () >|= Lwt_condition.broadcast !changed));
    let rec loop () =
      let seen = !changes in
      Lwt.catch (fun () -> f None >|= Option.some)
        (function Xs_protocol.Eagain -> Lwt.return_none | ex -> Lwt.fail ex) >>= function
      | Some x -> Lwt.return x
      | None when !off -> Lwt.fail Lwt.Canceled
      | None when !changes <> seen -> loop ()
      | None ->
        Lwt_condition.wait !changed >>= fun () ->
        if !off then Lwt.fail Lwt.Canceled else loop () in
    incr waits;
    Lwt.async (fun () ->
        Lwt.try_bind loop
          (fun x -> decr waits; if Lwt.is_sleeping result then Lwt.wakeup wakener x; Lwt.return_unit)
          (fun ex -> decr waits; if Lwt.is_sleeping result then Lwt.wakeup_exn wakener ex; Lwt.return_unit));
    result
  (* the names of the nodes under [path] *)
  let directory (h : handle) path =
    answered @@ fun () ->
    !on_directory path;
    if !denied path then Lwt.fail (Xs_protocol.Error "EACCES")
    else if !refuse_read () then Lwt.fail (Xs_protocol.Error "EIO") else
    let under = path ^ "/" in
    let name key _ l =
      if String.starts_with ~prefix:under key then
        let n = String.length under in
        List.hd (String.split_on_char '/' (String.sub key n (String.length key - n))) :: l
      else l in
    match List.sort_uniq compare (Hashtbl.fold name (seen_by h) []) with
    | [] -> Lwt.fail (Xs_protocol.Enoent path)
    | l -> Lwt.return l
  let no () = Lwt.fail_with "not simulated"
  let suspend () = no ()
  let resume () = no ()
  let mkdir (_ : handle) _ = no ()
  let setperms (_ : handle) _ _ = no ()
  let debug (_ : handle) _ = no ()
  let getdomainpath (_ : handle) _ = no ()
  let watch (_ : handle) _ _ = no ()
  let unwatch (_ : handle) _ _ = no ()
  let introduce (_ : handle) _ _ _ = no ()
  let set_target (_ : handle) _ _ = no ()
end
