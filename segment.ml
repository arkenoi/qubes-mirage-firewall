(* Software segmentation of an aggregated TCP packet, for a link that cannot
   carry it whole.

   A netvm that coalesces (Linux's GRO; feature-gso-tcpv4, which our uplink
   advertises) hands us TCP packets of up to 64 KB with don't-fragment
   set, expecting every hop to segment them or to pass them on to a peer
   that will. A client whose frontend did not ask for GSO frames cannot
   take them, and fragmenting is not allowed, so they used to be dropped
   (with a header-only frame sent in their place). [tcp packet ~max_len]
   cuts such a packet into segments of at most [max_len] bytes of IPv4
   packet each, as Linux's tcp_gso_segment does: the sequence number
   advances by the payload sent, PSH and FIN stay on the last segment only,
   and the IPv4 id counts up from the packet's. Both checksums are
   computed when each segment is marshalled (which, as for every packet
   the firewall marshals, clears CWR and ECE). SYN, RST and URG packets
   are never aggregated and are not cut.

   Nor is anything for a link narrower than 576 bytes, IPv4's minimum
   datagram size: a client sets its own link's MTU (the mtu key in its
   frontend directory), and at 48 one 64 KB packet made over 8000
   segments, holding the uplink's listen loop for milliseconds.
   mirage-net-xen's read_mtu (patches/mirage-net-xen) refuses such an MTU
   in the first place; this bounds the work to about 120 segments a packet
   whatever the link says. *)

let min_max_len = 576

let tcp (`IPv4 (ip, transport) : Nat_packet.t) ~max_len =
  match transport with
  | `TCP (tcp, payload)
    when not (tcp.Tcp.Tcp_packet.syn || tcp.rst || tcp.urg) ->
      let header = Nat_packet.length (`IPv4 (ip, `TCP (tcp, Cstruct.empty))) in
      let mss = max_len - header in
      let total = Cstruct.length payload in
      if max_len < min_max_len || total <= mss then None
      else
        let rec go off k acc =
          if off >= total then List.rev acc
          else
            let n = min mss (total - off) in
            let last = off + n >= total in
            let tcp' =
              {
                tcp with
                Tcp.Tcp_packet.sequence =
                  Tcp.Sequence.add tcp.sequence (Tcp.Sequence.of_int32 (Int32.of_int off));
                psh = tcp.psh && last;
                fin = tcp.fin && last;
              }
            in
            let ip' = { ip with Ipv4_packet.id = (ip.Ipv4_packet.id + k) land 0xffff } in
            go (off + n) (k + 1)
              ((`IPv4 (ip', `TCP (tcp', Cstruct.sub payload off n)) : Nat_packet.t) :: acc)
        in
        Some (go 0 0 [])
  | _ -> None
