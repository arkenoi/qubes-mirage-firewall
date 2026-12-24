
  (* Appended for the unit tests: build both ends of a vif in-process,
     without xenstore. *)
  let test_front ?(send_gso = false) ?(peer_takes_csum_blank = false) ~vif_id ~backend_id ~mac ~mtu ~peer_accepts_gso_v4 () =
    create_frontend ~send_gso ~vif_id ~backend_id ~mac ~mtu ~peer_accepts_gso_v4 ~peer_takes_csum_blank >>= fun transport ->
    let get_rx_grants t n =
      let rec take acc n l = match n, l with
        | 0, rest -> (acc, rest)
        | _, [] -> (acc, [])
        | n, hd :: tl -> take (hd :: acc) (n - 1) tl
      in
      let to_grant, remaining = take [] n t.free_pages in
      t.free_pages <- remaining;
      Lwt_list.map_s (fun page ->
        Xen_os.Xen.Export.get () >>= fun gnt ->
        Xen_os.Xen.Export.grant_access ~domid:backend_id ~writable:true gnt page;
        Lwt.return (gnt, page)
      ) to_grant
    in
    Lwt.return { t = transport; l = Lwt_mutex.create (); c = Lwt_condition.create (); get_rx_grants }

  (* What a frontend writes in xenstore for its backend. *)
  let test_rings nf =
    Xen_os.Xen.Gntref.(to_int32 nf.t.tx_gnt, to_int32 nf.t.rx_gnt), string_of_int (Xen_os.Eventchn.to_int nf.t.evtchn)

  let test_back ?(peer_takes_csum_blank = false) ?(accepts_gso_v4 = false) ~domid ~device_id ~frontend_mac
      ~mac ~mtu ~front ~peer_accepts_gso_v4 () =
    let cleanup = Cleanup.create () in
    create_backend ~cleanup ~domid ~device_id ~frontend_mac ~mac ~mtu
      ~tx_ring_ref:(Xen_os.Xen.Gntref.to_int32 front.t.tx_gnt)
      ~rx_ring_ref:(Xen_os.Xen.Gntref.to_int32 front.t.rx_gnt)
      ~event_channel:(string_of_int (Xen_os.Eventchn.to_int front.t.evtchn))
      ~peer_accepts_gso_v4 ~accepts_gso_v4 ~peer_takes_csum_blank
    >>= fun transport ->
    Lwt.return { t = transport; l = Lwt_mutex.create (); c = Lwt_condition.create ();
                 get_rx_grants = (fun _t _n -> Lwt.return []) }

  (* A backend for a frontend this test plays itself, which granted the
     two ring pages and bound [event_channel]. *)
  let test_back_rings ?(peer_takes_csum_blank = false) ?(accepts_gso_v4 = false) ~domid ~device_id
      ~frontend_mac ~mac ~mtu ~tx_ring_ref ~rx_ring_ref ~event_channel ~peer_accepts_gso_v4 () =
    let cleanup = Cleanup.create () in
    create_backend ~cleanup ~domid ~device_id ~frontend_mac ~mac ~mtu ~tx_ring_ref ~rx_ring_ref
      ~event_channel ~peer_accepts_gso_v4 ~accepts_gso_v4 ~peer_takes_csum_blank
    >>= fun transport ->
    Lwt.return { t = transport; l = Lwt_mutex.create (); c = Lwt_condition.create ();
                 get_rx_grants = (fun _t _n -> Lwt.return []) }

  (* A backend writes one frame on the receive ring as recorded elsewhere:
     [slots] in ring order, each the 8 bytes of a response or of a
     descriptor as some backend wrote them, with the bytes a data slot's
     response names in its page. Of a data slot only the id is changed,
     to the id of the request it answers (the frontend chose it); a
     descriptor (the slots after a data slot flagged extra_info, while
     XEN_NETIF_EXTRA_FLAG_MORE says more follow) goes as it was, its
     request spent. The bytes go into the request's page at the
     response's offset. Pushed and notified once, when the frame is whole;
     false, writing nothing, if fewer requests are posted than [slots]. *)
  let test_rx_write_raw ?(stray = false) nf (slots : (string * string) list) =
    match nf.t.ending with
    | Front _ -> invalid_arg "test_rx_write_raw: a backend"
    | Back { rx_grants ; rx_ring ; _ } ->
      Ring.Rpc.Back.take_requests rx_ring (fun slot -> ignore (Lwt_dllist.add_r (RX.Request.read slot) rx_grants));
      if Lwt_dllist.length rx_grants < List.length slots then false
      else begin
        let u16 s o = Char.code s.[o] lor (Char.code s.[o + 1] lsl 8) in
        ignore (List.fold_left (fun extras (raw, data) ->
            let req = Lwt_dllist.take_l rx_grants in
            let slot = Ring.Rpc.Back.(slot rx_ring (next_res_id rx_ring)) in
            Cstruct.blit_from_string raw 0 slot 0 8;
            if extras then u16 raw 0 land 0x100 <> 0 (* type, then flags: MORE *)
            else begin
              Cstruct.LE.set_uint16 slot 0 (if stray then req.RX.Request.id lxor 0x8000 else req.RX.Request.id);
              (match Xen_os.Xen.table.(Int32.to_int req.RX.Request.gref) with
               | Some page ->
                 if data <> "" then
                   Cstruct.blit_from_string data 0 (Io_page.to_cstruct page) (u16 raw 2) (String.length data)
               | None -> failwith "test_rx_write_raw: a request with no page granted");
              u16 raw 4 land Flags.to_int Flags.extra_info <> 0
            end) false slots);
        if Ring.Rpc.Back.push_responses_and_check_notify rx_ring then Xen_os.Eventchn.notify h nf.t.evtchn;
        true
      end

  (* The shared page of the receive ring, as either end sees it (the
     backend maps the frontend's grant): req_prod at 0, req_event at 4. *)
  let test_rx_sring nf =
    match Xen_os.Xen.table.(nf.t.rx_gnt) with
    | Some page -> Io_page.to_cstruct page
    | None -> failwith "test_rx_sring: no grant"

  (* Whether a peer with these features is sent blank checksums. *)
  let test_takes_blank ~no_csum_offload ~ipv6_csum_offload =
    Csum.peer_takes_blank { Features.supported with no_csum_offload; ipv6_csum_offload }

  let test_tx_sring nf =
    match Xen_os.Xen.table.(nf.t.tx_gnt) with
    | Some page -> Io_page.to_cstruct page
    | None -> failwith "test_tx_sring: no grant"

  (* [f ()] as a listen loop's drain runs it: frames written to backends
     wait in the copy batch until it ends. *)
  let test_drain f =
    Copies.enter ();
    Fun.protect ~finally:Copies.leave f

  let test_close nf = close nf.t

  (* A frontend's receive pages, free or posted: what it has not lost. *)
  let test_rx_pages nf =
    match nf.t.ending with
    | Front { rx_map ; _ } -> List.length nf.t.free_pages + Hashtbl.length rx_map
    | Back _ -> invalid_arg "test_rx_pages: a frontend"

  (* Whether a frontend still holds a page for receive request [id]. *)
  let test_rx_holds nf id =
    match nf.t.ending with
    | Front { rx_map ; _ } -> Hashtbl.mem rx_map id
    | Back _ -> invalid_arg "test_rx_holds: a frontend"

  (* The backend writes response [i] of the receive ring itself: id,
     offset, flags, status as they will be read. *)
  let test_rx_response nf ~id ~offset ~flags ~status =
    match nf.t.ending with
    | Back { rx_ring ; _ } ->
      let slot = Ring.Rpc.Back.(slot rx_ring (next_res_id rx_ring)) in
      Cstruct.LE.set_uint16 slot 0 id; Cstruct.LE.set_uint16 slot 2 offset;
      Cstruct.LE.set_uint16 slot 4 flags; Cstruct.LE.set_uint16 slot 6 (status land 0xffff);
      if Ring.Rpc.Back.push_responses_and_check_notify rx_ring then Xen_os.Eventchn.notify h nf.t.evtchn
    | Front _ -> invalid_arg "test_rx_response: a backend"

  (* The id of the next receive request a backend would take. *)
  let test_next_rx_request nf =
    match nf.t.ending with
    | Back { rx_grants ; rx_ring ; _ } ->
      Ring.Rpc.Back.take_requests rx_ring (fun slot -> ignore (Lwt_dllist.add_r (RX.Request.read slot) rx_grants));
      (Lwt_dllist.take_l rx_grants).RX.Request.id
    | Front _ -> invalid_arg "test_next_rx_request: a backend"

  let test_post_receive nf = Unified_RX_Ops.post_receive nf

  let test_closed nf = nf.t.closed

  (* A frontend that breaks the ring protocol: its receive request
     producer [k] slots ahead, more than the ring holds. Not notified. *)
  let test_overrun_rx nf k =
    match nf.t.ending with
    | Front { rx_ring = (ring, _); _ } ->
      for _ = 1 to k do ignore (Ring.Rpc.Front.next_req_id ring) done;
      Ring.Rpc.Front.push_requests ring
    | Back _ -> invalid_arg "test_overrun_rx: a frontend"

  let test_notify nf = Xen_os.Eventchn.notify h nf.t.evtchn

  (* A backend made by test_back, with the teardown create_backend_device
     wires up: a switch that a broken ring turns off. *)
  let test_teardown_switch nf =
    let switch = Lwt_switch.create () in
    tear_down_when_broken nf.t switch;
    switch

  let test_broken_vif ~domid ~device_id = Hashtbl.mem broken_vifs (domid, device_id)
end
