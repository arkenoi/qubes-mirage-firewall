(* The fast path for established TCP flows.

   The slow path parses every packet into mirage-nat's Nat_packet.t
   (IPv4 header, TCP header with its options as a list, payload view),
   translates it, and marshals a new packet into the link's buffer:
   about 1500 words allocated and 2-3 us per frame, nearly all of it per
   frame, not per byte. Here a TCP segment of a flow the NAT table already
   knows is rewritten where it lies, as the slow path would have sent it:
   the slow path's marshallers clear the IPv4 TOS byte (DSCP and ECN), the
   TCP reserved bits, NS, CWR and ECE, and the urgent pointer, so this
   does the same.

   Checksums. The IPv4 header checksum is checked (a packet whose header
   checksum is wrong goes to the slow path, which repairs it, as it always
   did) and recomputed over the 20 bytes. The TCP checksum is never summed
   over the payload here; what is done with it depends on what the sender
   said about it (Netif.Csum, from the ring flags):
   - a full checksum (none or validated): updated for the words the rewrite
     changes (RFC 1624, eqn. 3), which gives exactly what a recomputation
     gives when it was right, and keeps the error when it was wrong;
   - a blank one (csum_blank: a Linux netfront or netback leaves its TCP
     checksums to be completed, the field holding the folded pseudo-header
     sum): only the addresses are in that sum, so only they are updated, as
     Linux's inet_proto_csum_replace4 (..., pseudohdr = true) does, and the
     packet goes on flagged blank to a peer that takes that
     (Netif.peer_takes_csum_blank); for any other peer the checksum is
     completed over the segment, once.
   The flag the receiver gets says no more than the sender did:
   data_validated only if the sender said so (or blank, which implies it),
   none after a completion, as Linux sends a packet it checksummed itself.
   Not so for an aggregated frame to a client: the device flags every one
   data_validated, since Windows' driver needs that to give the segments it
   cuts their checksums (Netif.write_csum).

   A wrong full checksum is the one difference from the slow path, which
   parses without checking any checksum and marshals a fresh one, repairing
   it. Forwarding it still wrong is what a Linux router does; the receiver
   drops the segment. The slow path never drops a packet for its checksum,
   so the fast path still forwards nothing the slow path would drop.

   Anything the slow path would treat differently goes to the slow path:
   IP options, fragments, TTL 0, the URG flag, a wrong IPv4 header
   checksum, and TCP options that the slow path would not marshal back
   exactly as they came, or would not parse at all: an MSS option below 88,
   mirage-tcpip's floor, makes its parser reject the segment, which the
   slow path then drops (see [options_round_trip]).
   test/unit/fast_path_test.ml compares the two on random packets. *)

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

(* The 20-byte IPv4 header [ip] starts with sums, with its checksum, to
   0xffff (RFC 1071). *)
let ipv4_header_ok ip =
  let rec sum i acc = if i = 20 then acc else sum (i + 2) (acc + Cstruct.BE.get_uint16 ip i) in
  let s = sum 0 0 in
  let s = (s land 0xffff) + (s lsr 16) in
  let s = (s land 0xffff) + (s lsr 16) in
  s = 0xffff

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
    else if not (ipv4_header_ok ip) then None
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

(* One's-complement arithmetic on 16-bit words held in OCaml ints. A sum
   of up to a few dozen terms below 2^17 folds to 16 bits in two steps. *)
let fold x =
  let x = (x land 0xffff) + (x lsr 16) in
  (x land 0xffff) + (x lsr 16)

(* The change of a 16-bit word from [o] to [n], to add to a sum:
   ~m + m' in RFC 1624's terms. *)
let delta o n = (lnot o land 0xffff) + n

let delta32 o n =
  let o = Int32.to_int o land 0xffff_ffff and n = Int32.to_int n land 0xffff_ffff in
  delta (o lsr 16) (n lsr 16) + delta (o land 0xffff) (n land 0xffff)

(* Complete a blank checksum: over the [len] bytes from the TCP header on,
   the pseudo-header sum in place. *)
let complete tcp ~len =
  Cstruct.BE.set_uint16 tcp 16 (Tcpip_checksum.ones_complement (Cstruct.sub tcp 0 len))

(* Rewrite a [candidate]'s first [len] bytes in place, as translated to
   [src]:[src_port] -> [dst]:[dst_port]. [csum] is what its sender said
   about its TCP checksum (Netif.Csum); [blank_ok] whether the peer it goes
   to takes a blank one. Returns what to tell that peer (Netif.Csum). *)
let rewrite ip ~len ~src ~dst ~src_port ~dst_port ~csum ~blank_ok =
  let src32 = Ipaddr.V4.to_int32 src and dst32 = Ipaddr.V4.to_int32 dst in
  let tcp = Cstruct.shift ip 20 in
  (* the changes the pseudo-header sees, and the header's own *)
  let d_pseudo =
    delta32 (Cstruct.BE.get_uint32 ip 12) src32 + delta32 (Cstruct.BE.get_uint32 ip 16) dst32
  in
  let w12 = Cstruct.BE.get_uint16 tcp 12 and w18 = Cstruct.BE.get_uint16 tcp 18 in
  let w12' = w12 land 0xf03f in
  let d_header =
    delta (Cstruct.BE.get_uint16 tcp 0) src_port
    + delta (Cstruct.BE.get_uint16 tcp 2) dst_port
    + delta w12 w12' + delta w18 0
  in
  Cstruct.set_uint8 ip 1 0;
  Cstruct.set_uint8 ip 8 (Cstruct.get_uint8 ip 8 - 1);
  Cstruct.BE.set_uint32 ip 12 src32;
  Cstruct.BE.set_uint32 ip 16 dst32;
  Cstruct.BE.set_uint16 ip 10 0;
  Cstruct.BE.set_uint16 ip 10 (Tcpip_checksum.ones_complement (Cstruct.sub ip 0 20));
  Cstruct.BE.set_uint16 tcp 0 src_port;
  Cstruct.BE.set_uint16 tcp 2 dst_port;
  Cstruct.BE.set_uint16 tcp 12 w12';
  Cstruct.BE.set_uint16 tcp 18 0;
  let field = Cstruct.BE.get_uint16 tcp 16 in
  if csum <> Netif.Csum.blank then begin
    (* a full checksum: HC' = ~(~HC + ~m + m') *)
    Cstruct.BE.set_uint16 tcp 16 (lnot (fold ((lnot field land 0xffff) + d_pseudo + d_header)) land 0xffff);
    csum
  end else begin
    (* a pseudo-header sum, not complemented *)
    Cstruct.BE.set_uint16 tcp 16 (fold (field + d_pseudo));
    if blank_ok then Netif.Csum.blank
    else begin
      complete tcp ~len:(len - 20);
      Netif.Csum.validated
    end
  end
