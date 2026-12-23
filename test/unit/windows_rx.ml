(* What a Windows client makes of its receive ring, as far as IPv4 and
   checksums go: a transcription of its PV network driver, xenvif's receiver.c
   and parse.c (xcp-ng/win-xenvif at c042e3b5b, the same in 94853a036, which
   Qubes Windows Tools 4.2.1 carry: ReceiverRingPoll,
   ReceiverRingProcessPacket, ParsePacket, ReceiverRingProcessStandardPacket,
   ReceiverRingProcessLargePacket, __ReceiverRingBuildSegment,
   ReceiverRingProcessChecksum), with the options that xennet, the miniport
   above it, asks for (its adapter.c), and then of what Windows' own TCP/IP
   does with the driver's verdicts. *)

open Wire

(* NETRXF_* *)
let data_validated = 1 and csum_blank = 2 and more_data = 4 and extra_info = 8

(* XENVIF_VIF_OFFLOAD_OPTIONS, from the adapter's advanced settings, and a
   parameter of the driver's own, which only the registry changes *)
type options = {
  ip_checksum : bool; (* OffloadIpVersion4HeaderChecksum *)
  tcp_checksum : bool; (* OffloadIpVersion4TcpChecksum *)
  udp_checksum : bool; (* OffloadIpVersion4UdpChecksum *)
  checksum_value : bool; (* NeedChecksumValue *)
  large : bool; (* OffloadIpVersion4LargePacket *)
  split : bool; (* NeedLargePacketSplit *)
  calculate : bool; (* ReceiverCalculateChecksums *)
}

(* with none of the settings changed; xennet sets split wherever it sets large *)
let defaults =
  { ip_checksum = true; tcp_checksum = true; udp_checksum = true; checksum_value = true; large = true; split = true;
    calculate = true }

(* A frame as the ring says it: its bytes, the flags of all its slots, the
   segment size of its descriptor (0: none) *)
type packet = { bytes : string; flags : int; mss : int }

(* ReceiverRingPoll over the ring's slots in order, each with the bytes it
   names. A slot of an error ends the frame's life. *)
let poll slots =
  let packets = ref [] and errors = ref 0 in
  let b = Buffer.create 65536 in
  let extra = ref false and eop = ref false and error = ref false and flags = ref 0 and mss = ref 0 in
  List.iter (fun (raw, data) ->
      if !extra then begin
        if Char.code raw.[0] = 1 then mss := u16 raw 2;
        extra := Char.code raw.[1] land 1 <> 0
      end else begin
        let fl = u16 raw 4 in
        if u16 raw 6 >= 0x8000 then error := true;
        Buffer.add_string b data;
        flags := !flags lor fl;
        eop := fl land more_data = 0;
        extra := fl land extra_info <> 0
      end;
      if !eop && not !extra then begin
        if !error then incr errors
        else packets := { bytes = Buffer.contents b; flags = !flags; mss = !mss } :: !packets;
        Buffer.clear b;
        eop := false; error := false; flags := 0; mss := 0
      end) slots;
  (List.rev !packets, !errors)

(* ParsePacket: what a frame is to the driver, or None for one that it finds
   broken, and drops. A fragment is no more to it than a protocol it does not
   know. *)
type kind = Not_ip | Tcp | Udp | Other

let parse d =
  let there n = String.length d >= n in
  if not (there 14) then None
  else if be16 d 12 <> 0x0800 then Some Not_ip
  else if (not (there 34)) || Char.code d.[14] lsr 4 <> 4 || be16 d 16 > String.length d - 14 then None
  else
    let t = 14 + ip_header d in
    if t < 34 || not (there t) then None
    else if be16 d 20 land 0x3fff <> 0 then Some Other
    else
      match Char.code d.[23] with
      | 6 -> if there (t + 20) && tcp_header d >= 20 && there (t + tcp_header d) then Some Tcp else None
      | 17 -> if there (t + 8) then Some Udp else None
      | _ -> Some Other

type verdict = Succeeded | Failed | Not_validated

(* What goes up to NDIS: a frame and what the driver says of its checksums,
   the IP header's and the TCP segment's or UDP datagram's *)
type piece = { data : string; kind : kind; ip : verdict; transport : verdict }

let tcp_at d = 14 + ip_header d

(* the TCP or UDP checksum over what is there (ChecksumPseudoHeader and
   ChecksumTcpPacket or ChecksumUdpPacket, all by the IP header's length) *)
let set_sum ~proto ~at b =
  let d = Bytes.to_string b in
  let t = 14 + ip_header d and len = be16 d 16 - ip_header d in
  set16 b (t + at) 0;
  set16 b (t + at) (lnot (sum16 ~init:(sum16 d 26 8 + proto + len) (Bytes.to_string b) t len) land 0xffff)

(* ReceiverRingProcessChecksum *)
let process_checksum o flags kind d =
  let validated = flags land data_validated <> 0 in
  let verdict ok = if ok then Succeeded else Failed in
  let look offload right =
    if not offload then Not_validated else if validated then Succeeded else verdict (right d) in
  let anew ~proto ~at =
    if (o.checksum_value || o.calculate) && validated then begin
      let b = Bytes.of_string d in
      set_sum ~proto ~at b;
      Bytes.to_string b
    end else d in
  let ip = if o.ip_checksum && kind <> Not_ip then verdict (ipv4_ok d) else Not_validated in
  match kind with
  | Tcp -> { data = anew ~proto:6 ~at:16; kind; ip; transport = look o.tcp_checksum tcp_ok }
  | Udp -> { data = anew ~proto:17 ~at:6; kind; ip; transport = look o.udp_checksum udp_ok }
  | Other | Not_ip -> { data = d; kind; ip; transport = Not_validated }

let set_ip_sum b =
  set16 b 24 0;
  let s = Bytes.to_string b in
  set16 b 24 (lnot (sum16 s 14 (ip_header s)) land 0xffff)

(* ReceiverRingProcessLargePacket: without large receive offload the frame is
   cut into segments of its descriptor's size, with it one segment at most is
   cut off its front and the rest goes up as it is. Only the IP header's
   checksum is set anew here. *)
let process_large o { bytes = d; flags; mss } =
  let hl = headers d in
  let parent = Bytes.of_string (String.sub d 0 hl) in
  let flags_at = tcp_at d + 13 and seq_at = tcp_at d + 4 in
  (* __ReceiverRingBuildSegment *)
  let build_segment at size =
    let s = Bytes.cat parent (Bytes.of_string (String.sub d at size)) in
    let p = Bytes.to_string parent in
    set16 parent 18 ((be16 p 18 + 1) land 0xffff);
    set16 parent 16 (be16 p 16 - size);
    set32 parent seq_at ((be32 p seq_at + size) land 0xffff_ffff);
    Bytes.set parent flags_at (Char.chr (Char.code p.[flags_at] land lnot 0x80)); (* CWR *)
    set16 s 16 (hl - 14 + size);
    set_ip_sum s;
    Bytes.set s flags_at (Char.chr (Char.code p.[flags_at] land lnot 0x09)); (* PSH, FIN *)
    Bytes.to_string s in
  let rec go at length acc =
    if length = 0 then acc
    else if o.large && not o.split then rest at acc
    else begin
      let size = min length mss in
      let acc = process_checksum o flags Tcp (build_segment at size) :: acc in
      if not o.large then go (at + size) (length - size) acc
      else if length > size then rest (at + size) acc
      else acc
    end
  and rest at acc =
    set_ip_sum parent;
    process_checksum o flags Tcp (Bytes.to_string parent ^ String.sub d at (String.length d - at)) :: acc in
  List.rev (go hl (payload d) [])

(* ReceiverRingProcessPacket: broken frames and those for other addresses are
   filtered out, and so are those longer than the link that no descriptor
   explains. Any frame with one is taken for a TCP segment. *)
let process ?(mtu = 1500) o ~mac p =
  match parse p.bytes with
  | None -> []
  | Some _ when String.sub p.bytes 0 6 <> Macaddr.to_octets mac -> []
  | Some Tcp when p.mss <> 0 -> process_large o p
  | Some _ when p.mss <> 0 -> failwith "a descriptor on a frame that is no TCP segment"
  | Some _ when String.length p.bytes > mtu + 18 -> []
  | Some kind -> [ process_checksum o p.flags kind p.bytes ]

(* Windows' TCP/IP: what the driver found wrong is dropped, what it did not
   look at is looked at (but not here in a fragment, whose checksum is the
   whole packet's) *)
let accepted p =
  let ok v right = match v with Succeeded -> true | Failed -> false | Not_validated -> right p.data in
  match p.kind with
  | Not_ip -> true
  | Tcp -> ok p.ip ipv4_ok && ok p.transport tcp_ok
  | Udp -> ok p.ip ipv4_ok && ok p.transport udp_ok
  | Other -> ok p.ip ipv4_ok
