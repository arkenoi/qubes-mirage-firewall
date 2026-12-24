(* A packet a rule drops: the reason is not formatted unless it is logged. *)

let failures = ref 0
let check name ok =
  Printf.printf "%s %s\n%!" (if ok then "PASS" else "FAIL") name;
  if not ok then incr failures

let () =
  let rule =
    match Pf_qubes.Parse_qubes.parse_qubes ~number:3 "action=drop proto=tcp dstports=25-25" with
    | Ok r -> r | Error e -> failwith e in
  let link = object
    method my_mac = Macaddr.broadcast
    method max_frame_size = 1514
    method max_gso_frame = 0
    method mtu = 1500
    method my_ip = Ipaddr.V4.of_string_exn "10.137.0.5"
    method other_ip = Ipaddr.V4.of_string_exn "10.137.0.20"
    method writev ?size:_ ?gso_size:_ _ _ = Lwt.return_unit
    method write_ipv4 ~csum:_ ~gso_size:_ ~len:_ _ = Lwt.return_unit
    method takes_csum_blank = false
    method takes_gso_blank = false
    method other_mac = Macaddr.broadcast
    method log_header = "test"
    method drops = Fw_utils.drops ()
    method get_rules = [ rule ]
    method set_rules _ = ()
  end in
  let tcp = { Tcp.Tcp_packet.urg = false; ack = false; psh = false; rst = false; syn = true; fin = false;
              window = 1; options = []; sequence = Tcp.Sequence.of_int32 0l; ack_number = Tcp.Sequence.of_int32 0l;
              src_port = 40000; dst_port = 25 } in
  let ip = { Ipv4_packet.src = link#other_ip; dst = Ipaddr.V4.of_string_exn "185.220.101.1"; id = 0; off = 0;
             ttl = 64; proto = 6; options = Cstruct.empty } in
  let packet = { Packet.ipv4_header = ip; transport_header = `TCP tcp; transport_payload = Cstruct.empty;
                 src = `Client (link :> Fw_utils.client_link); dst = `External (Ipaddr.V4 ip.Ipv4_packet.dst) } in
  let dns_client _ = Lwt.return (Error (`Msg "no dns")) in
  match Lwt.poll (Rules.from_client dns_client [] packet) with
  | Some (`Drop reason) ->
    check "rules: the drop reason is not formatted when nothing logs it" (not (Lazy.is_val reason));
    let s = Lazy.force reason in
    check "rules: it says which rule" (String.length s > 12 && String.sub s 0 12 = "rule number ");
    exit (if !failures = 0 then 0 else 1)
  | _ -> check "rules: the rule drops the packet" false; exit 1
