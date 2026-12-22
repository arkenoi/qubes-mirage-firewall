
  (* Appended for the unit tests: build both ends of a vif in-process,
     without xenstore. *)
  let test_front ?(peer_takes_csum_blank = false) ~vif_id ~backend_id ~mac ~mtu ~peer_accepts_gso_v4 () =
    create_frontend ~vif_id ~backend_id ~mac ~mtu ~peer_accepts_gso_v4 ~peer_takes_csum_blank >>= fun transport ->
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

  let test_back ?(peer_takes_csum_blank = false) ~domid ~device_id ~frontend_mac ~mac ~mtu ~front
      ~peer_accepts_gso_v4 () =
    let cleanup = Cleanup.create () in
    create_backend ~cleanup ~domid ~device_id ~frontend_mac ~mac ~mtu
      ~tx_ring_ref:(Xen_os.Xen.Gntref.to_int32 front.t.tx_gnt)
      ~rx_ring_ref:(Xen_os.Xen.Gntref.to_int32 front.t.rx_gnt)
      ~event_channel:(string_of_int (Xen_os.Eventchn.to_int front.t.evtchn))
      ~peer_accepts_gso_v4 ~accepts_gso_v4:false ~peer_takes_csum_blank
    >>= fun transport ->
    Lwt.return { t = transport; l = Lwt_mutex.create (); c = Lwt_condition.create ();
                 get_rx_grants = (fun _t _n -> Lwt.return []) }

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

  let test_close nf = nf.t.closed <- true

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
