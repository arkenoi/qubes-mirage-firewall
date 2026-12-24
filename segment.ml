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

(* The segment of an aggregated packet that starts at [off] in its [payload],
   its [k]th from 0, with [n] bytes of it. *)
let segment ip (tcp : Tcp.Tcp_packet.t) payload ~off ~n ~k : Nat_packet.t =
  let last = off + n >= Cstruct.length payload in
  let tcp' =
    {
      tcp with
      sequence = Tcp.Sequence.add tcp.sequence (Tcp.Sequence.of_int32 (Int32.of_int off));
      psh = tcp.psh && last;
      fin = tcp.fin && last;
    }
  in
  let ip' = { ip with Ipv4_packet.id = (ip.Ipv4_packet.id + k) land 0xffff } in
  `IPv4 (ip', `TCP (tcp', Cstruct.sub payload off n))

(* the length of a TCP packet's headers *)
let header_length (`IPv4 (ip, transport) : Nat_packet.t) =
  match transport with
  | `TCP (tcp, _) -> Nat_packet.length (`IPv4 (ip, `TCP (tcp, Cstruct.empty)))
  | _ -> 0

let tcp (`IPv4 (ip, transport) as packet : Nat_packet.t) ~max_len =
  match transport with
  | `TCP (tcp, payload)
    when not (tcp.Tcp.Tcp_packet.syn || tcp.rst || tcp.urg) ->
      let mss = max_len - header_length packet in
      let total = Cstruct.length payload in
      if max_len < min_max_len || total <= mss then None
      else
        let rec go off k acc =
          if off >= total then List.rev acc
          else
            let n = min mss (total - off) in
            go (off + n) (k + 1) (segment ip tcp payload ~off ~n ~k :: acc)
        in
        Some (go 0 0 [])
  | _ -> None

(* The other direction: a client's aggregated packets, which it sends if our
   netback has written feature-gso-tcpv4 (--client-gso).

   These come with a descriptor that says how large the segments are to be
   ([gso_size] bytes of payload), and are cut into those rather than into the
   largest the link carries: the client's TCP knows what its path carries
   further on, and counts in those segments. Don't-fragment does not matter,
   as nothing is fragmented.

   [min_gso_size] limits a packet to 1365 segments. No flow through this
   firewall has smaller ones: its first packet goes through the slow path,
   whose parser rejects a SYN with an MSS below 88, and TCP options take at
   most 40 bytes of that. *)

let min_gso_size = 48

(* The segments' size on a link that carries [mtu] bytes, for a packet with
   [headers]. Not below [min_gso_size], whatever the link says: one that
   carries less than 576 is refused by mirage-net-xen, as above, and would
   not be sent what is too large for it. *)
let mss ~gso_size ~mtu ~headers = max min_gso_size (min gso_size (mtu - headers))

(* 16-bit words added up, folded to 16 bits: never 0 unless they all are. *)
let fold x =
  let x = (x land 0xffff) + (x lsr 16) in
  (x land 0xffff) + (x lsr 16)

(* What a blank TCP checksum field holds (Netif.Csum): the sum over the
   pseudo-header, for [len] bytes of TCP under the IPv4 header [ip] *)
let pseudo_header_sum ip ~len =
  let word i = Cstruct.BE.get_uint16 ip i in
  fold (word 12 + word 14 + word 16 + word 18 + 6 + len)

let ip_header ip = (Cstruct.get_uint8 ip 0 land 0xf) * 4

(* Of a TCP packet, from its IPv4 header on, that [aggregated] accepted: the
   length of its headers, and of what they are followed by *)
let headers ip =
  let ihl = ip_header ip in
  ihl + ((Cstruct.get_uint8 ip (ihl + 12) lsr 4) * 4)

let payload ip = Cstruct.length ip - headers ip

(* [aggregated frame ~blank ~gso_size] is the IPv4 packet in a client's
   Ethernet frame that came with a descriptor, less any padding, or why the
   frame is to be dropped: it is not something TCP aggregates, or a router
   would drop it.

   The packet's TCP checksum is blank from here on, since each segment needs
   one of its own. It should have been before ([blank], Netif.Csum); if the
   client did not say so, the field must hold the pseudo-header's sum all the
   same (some frontends forget the flag, and Linux's netback makes up for
   them), or a full checksum, which must be right: what is wrong would
   otherwise go on with checksums that say it is not. *)
let aggregated frame ~blank ~gso_size =
  let size = Cstruct.length frame - 14 in
  if size < 40 || Cstruct.BE.get_uint16 frame 12 <> 0x0800 then Error "it is not IPv4"
  else
    let ip = Cstruct.shift frame 14 in
    let ihl = ip_header ip and len = Cstruct.BE.get_uint16 ip 2 in
    if
      Cstruct.get_uint8 ip 0 lsr 4 <> 4
      || ihl < 20 || len < ihl + 20 || len > size
      || Tcpip_checksum.ones_complement (Cstruct.sub ip 0 ihl) <> 0
    then Error "a bad IPv4 header"
    else if Cstruct.BE.get_uint16 ip 6 land 0x3fff <> 0 then Error "it is a fragment"
    else if Cstruct.get_uint8 ip 9 <> 6 then Error "it is not TCP"
    else
      let ip = Cstruct.sub ip 0 len in
      let tcp = Cstruct.shift ip ihl in
      if Cstruct.get_uint8 tcp 12 lsr 4 < 5 || payload ip < 0 then Error "a bad TCP header"
      else if Cstruct.get_uint8 tcp 13 land 0x26 <> 0 then Error "it has SYN, RST or URG set"
      else if payload ip = 0 then Error "it has no payload"
      else if gso_size < min_gso_size then Error "its segments are too small"
      else
        let sum = pseudo_header_sum ip ~len:(len - ihl) in
        if
          blank
          || Cstruct.BE.get_uint16 tcp 16 = sum
          || fold (sum + (lnot (Tcpip_checksum.ones_complement tcp) land 0xffff)) = 0xffff
        then begin
          Cstruct.BE.set_uint16 tcp 16 sum;
          Ok ip
        end
        else Error "a wrong TCP checksum"

(* [iter_s packet ~mss f]: [f] on each segment, of [mss] bytes of payload, of
   an aggregated packet, made when [f] is done with the one before. *)
let iter_s (`IPv4 (ip, transport) as packet : Nat_packet.t) ~mss f =
  match transport with
  | `TCP (tcp, payload) ->
      let total = Cstruct.length payload in
      let rec go off k =
        if off >= total then Lwt.return_unit
        else
          let n = min mss (total - off) in
          Lwt.bind (f (segment ip tcp payload ~off ~n ~k)) (fun () -> go (off + n) (k + 1))
      in
      go 0 0
  | _ -> f packet

(* [in_place ip ~len ~mss write]: the same for the fast path, whose packet is
   the [len] bytes at [ip], with a blank checksum, no IPv4 options and CWR
   cleared (only the first segment would keep it). A segment is made where its
   payload lies, by putting its headers in front of it, over the end of the
   one before, with which [write] must be done when its promise resolves.
   Other flows get their turn between two segments for the netvm, when its
   ring, of 256 slots, is full and [write] waits for room. What is for a
   client is cut in one go, as nothing waits for a client. *)
let in_place ip ~len ~mss write =
  let headers = headers ip in
  let header = Cstruct.to_string ip ~off:0 ~len:headers in
  let id = Cstruct.BE.get_uint16 ip 4 and flags = Cstruct.get_uint8 ip 33 in
  let sequence = Cstruct.BE.get_uint32 ip 24 in
  let total = len - headers in
  let rec go off k =
    if off >= total then Lwt.return_unit
    else begin
      let n = min mss (total - off) in
      let len = headers + n in
      let segment = Cstruct.sub ip off len in
      Cstruct.blit_from_string header 0 segment 0 headers;
      Cstruct.BE.set_uint16 segment 2 len;
      Cstruct.BE.set_uint16 segment 4 ((id + k) land 0xffff);
      Cstruct.BE.set_uint16 segment 10 0;
      Cstruct.BE.set_uint16 segment 10 (Tcpip_checksum.ones_complement (Cstruct.sub segment 0 20));
      Cstruct.BE.set_uint32 segment 24 (Int32.add sequence (Int32.of_int off));
      (* PSH and FIN *)
      if off + n < total then Cstruct.set_uint8 segment 33 (flags land lnot 0x09);
      Cstruct.BE.set_uint16 segment 36 (pseudo_header_sum segment ~len:(len - 20));
      Lwt.bind (write segment ~len) (fun () -> go (off + n) (k + 1))
    end
  in
  go 0 0
