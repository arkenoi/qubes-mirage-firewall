(* vchan over this process's memory, for the tests of mirage-qubes: both ends
   of every vchan, dom0's and the firewall's, live here. The parts are
   vchan's own but for the memory, which the tests can look into. *)

module Config = struct
  type t = { ring_ref : string; event_channel : string }

  let offered : (string, t) Hashtbl.t = Hashtbl.create 16

  let write ~client_domid:_ ~port t =
    Hashtbl.replace offered (Vchan.Port.to_string port) t;
    Lwt.return_unit

  (* the server has to be there first *)
  let read ~server_domid:_ ~port = Lwt.return (Hashtbl.find offered (Vchan.Port.to_string port))
  let delete ~client_domid:_ ~port = Hashtbl.remove offered (Vchan.Port.to_string port); Lwt.return_unit
end

module Memory = struct
  type grant = int32

  let grant_of_int32 x = x
  let int32_of_grant x = x

  type share = { grants : grant list; pages : Io_page.t }

  let grants_of_share s = s.grants
  let buf_of_share s = s.pages

  (* first grant -> the pages shared with it *)
  let shared : (grant, Io_page.t) Hashtbl.t = Hashtbl.create 16
  let next = ref 0l

  let share ~domid:_ ~npages ~rw:_ =
    let pages = Io_page.get npages in
    let grants = List.init npages (fun _ -> next := Int32.succ !next; !next) in
    Hashtbl.replace shared (List.hd grants) pages;
    { grants; pages }

  let unshare s = Hashtbl.remove shared (List.hd s.grants); Lwt.return_unit

  type mapping = Io_page.t

  let buf_of_mapping m = m
  let mapped = ref 0
  let map ~domid:_ ~grant ~rw:_ = incr mapped; Hashtbl.find shared grant
  let mapv ~grants ~rw:_ = incr mapped; Hashtbl.find shared (snd (List.hd grants))
  let unmap _ = decr mapped
end

include Vchan.Endpoint.Make (Vchan.In_memory_events) (Memory) (Config)
