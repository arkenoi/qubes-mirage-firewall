(* The fast path for established TCP flows.

   The slow path parses every packet into mirage-nat's Nat_packet.t
   (IPv4 header, TCP header with its options as a list, payload view),
   translates it, and marshals a new packet into the link's buffer:
   about 1500 words allocated and 2-3 us per frame, nearly all of it per
   frame, not per byte. Here a TCP segment of a flow the NAT table already
   knows is rewritten where it lies, and the result is byte for byte what
   the slow path would have sent: the slow path's marshallers clear the
   IPv4 TOS byte (DSCP and ECN), the TCP reserved bits, NS, CWR and ECE,
   and the urgent pointer, and recompute both checksums in full, so this
   does the same. The TCP checksum is recomputed rather than updated
   incrementally on purpose: Linux netfronts send their own packets with a
   blank (offloaded) checksum, which only a full recomputation repairs.

   Anything the slow path would treat differently goes to the slow path:
   IP options, fragments, TTL 0, the URG flag, and TCP options that the
   slow path would not marshal back exactly as they came, or would not
   parse at all: an MSS option below 88, mirage-tcpip's floor, makes its
   parser reject the segment, which the slow path then drops (see
   [options_round_trip]). test/unit/fast_path_test.ml compares the two on
   random packets. *)

type candidate = {
  src : Ipaddr.V4.t;
  dst : Ipaddr.V4.t;
  src_port : int;
  dst_port : int;
  len : int; (* the IPv4 total length *)
}

(* Whether Tcp.Options.unmarshal then Tcp.Options.marshal reproduce the
   option bytes [opts] exactly, with the same length (so the same data
   offset). Accepted: NOP; an MSS of at least 88 (Tcp.Options.unmarshal
   refuses a smaller one, and with it the whole segment); window scale
   and SACK-permitted with their fixed lengths; a timestamp; a SACK option
   with no block or one (two or more come back in reverse order); any
   other option kind with a length of at least 2 (kept as Unknown); and an
   end-of-options byte followed by zeros only, where the marshaller's
   padding to a 4-byte boundary gives the same length. Everything else is
   the slow path's business: options it rejects, a truncated one, bytes
   after an end of options. *)
let options_round_trip opts =
  let n = Cstruct.length opts in
  let rec go i =
    if i = n then true
    else
      match Cstruct.get_uint8 opts i with
      | 0 ->
          let rec zeros j = j = n || (Cstruct.get_uint8 opts j = 0 && zeros (j + 1)) in
          zeros i && (i + 3) / 4 * 4 = n
      | 1 -> go (i + 1)
      | kind ->
          if i + 2 > n then false
          else
            let l = Cstruct.get_uint8 opts (i + 1) in
            if l < 2 || i + l > n then false
            else
              let ok =
                match kind with
                | 2 -> l = 4 && Cstruct.BE.get_uint16 opts (i + 2) >= 88
                | 3 -> l = 3
                | 4 -> l = 2
                | 5 -> l = 2 || l = 10
                | 8 -> l = 10
                | _ -> true
              in
              ok && go (i + l)
  in
  go 0

(* [candidate ip] is [Some c] if [ip], an IPv4 packet starting at its
   header (link padding may follow), is a TCP segment this path rewrites
   exactly as the slow path would; the NAT lookup is still to be done. *)
let candidate ip =
  let buf_len = Cstruct.length ip in
  if buf_len < 40 || Cstruct.get_uint8 ip 0 <> 0x45 || Cstruct.get_uint8 ip 9 <> 6 then None
  else
    let len = Cstruct.BE.get_uint16 ip 2 in
    if len < 40 || len > buf_len then None
    else if Cstruct.BE.get_uint16 ip 6 land 0x3fff <> 0 then None (* a fragment *)
    else if Cstruct.get_uint8 ip 8 = 0 then None (* TTL exceeded *)
    else
      let tcp = Cstruct.shift ip 20 in
      let data_offset = (Cstruct.get_uint8 tcp 12 lsr 4) * 4 in
      if data_offset < 20 || 20 + data_offset > len then None
      else if Cstruct.get_uint8 tcp 13 land 0x20 <> 0 then None (* URG *)
      else if not (options_round_trip (Cstruct.sub tcp 20 (data_offset - 20))) then None
      else
        Some
          {
            src = Ipaddr.V4.of_int32 (Cstruct.BE.get_uint32 ip 12);
            dst = Ipaddr.V4.of_int32 (Cstruct.BE.get_uint32 ip 16);
            src_port = Cstruct.BE.get_uint16 tcp 0;
            dst_port = Cstruct.BE.get_uint16 tcp 2;
            len;
          }

let pseudoheader = Cstruct.create 12

(* Rewrite a [candidate]'s first [len] bytes in place, as translated to
   [src]:[src_port] -> [dst]:[dst_port]. *)
let rewrite ip ~len ~src ~dst ~src_port ~dst_port =
  let src32 = Ipaddr.V4.to_int32 src and dst32 = Ipaddr.V4.to_int32 dst in
  Cstruct.set_uint8 ip 1 0;
  Cstruct.set_uint8 ip 8 (Cstruct.get_uint8 ip 8 - 1);
  Cstruct.BE.set_uint32 ip 12 src32;
  Cstruct.BE.set_uint32 ip 16 dst32;
  Cstruct.BE.set_uint16 ip 10 0;
  Cstruct.BE.set_uint16 ip 10 (Tcpip_checksum.ones_complement (Cstruct.sub ip 0 20));
  let tcp = Cstruct.sub ip 20 (len - 20) in
  Cstruct.BE.set_uint16 tcp 0 src_port;
  Cstruct.BE.set_uint16 tcp 2 dst_port;
  Cstruct.set_uint8 tcp 12 (Cstruct.get_uint8 tcp 12 land 0xf0);
  Cstruct.set_uint8 tcp 13 (Cstruct.get_uint8 tcp 13 land 0x3f);
  Cstruct.BE.set_uint16 tcp 18 0;
  Cstruct.BE.set_uint16 tcp 16 0;
  Cstruct.BE.set_uint32 pseudoheader 0 src32;
  Cstruct.BE.set_uint32 pseudoheader 4 dst32;
  Cstruct.set_uint8 pseudoheader 8 0;
  Cstruct.set_uint8 pseudoheader 9 6;
  Cstruct.BE.set_uint16 pseudoheader 10 (len - 20);
  Cstruct.BE.set_uint16 tcp 16 (Tcpip_checksum.ones_complement_list [ pseudoheader; tcp ])
