(* Frames as the replay tests handle them, and what is to become of them,
   independently of the firewall's code: strings of bytes from the ethernet
   header on, captures of ring slots, checksums, the rewriting of an address
   and Linux's segmentation. *)

let u16 s o = Char.code s.[o] lor (Char.code s.[o + 1] lsl 8)
let be16 s o = (Char.code s.[o] lsl 8) lor Char.code s.[o + 1]
let be32 s o = (be16 s o lsl 16) lor be16 s (o + 2)
let set16 b o v = Bytes.set b o (Char.chr ((v lsr 8) land 0xff)); Bytes.set b (o + 1) (Char.chr (v land 0xff))
let set32 b o v = set16 b o ((v lsr 16) land 0xffff); set16 b (o + 2) (v land 0xffff)

(* ---- captures of a ring ---- *)

(* A frame's slots as they stand in the ring, each with the bytes its request
   or response names in its page ("" for an extra_info slot) *)
type frame = { slots : (string * string) list }

(* [batches]: the frames written together, in order *)
type case = { name : string; batches : frame list list }

(* A receive ring's responses, 8 bytes each, or a transmit ring's requests,
   12 bytes each *)
let rx_format = ("GROCAP1\n", 8)
let tx_format = ("TXCAP1\n", 12)

let read_capture ?(format = rx_format) path =
  let ic = open_in_bin path in
  let s = really_input_string ic (in_channel_length ic) in
  close_in ic;
  let magic, slot = format in
  let pos = ref (String.length magic) in
  if String.length s < !pos || String.sub s 0 !pos <> magic then failwith (path ^ ": not a " ^ String.trim magic ^ " capture");
  let take n = let r = String.sub s !pos n in pos := !pos + n; r in
  let byte () = Char.code (take 1).[0] in
  let cases = ref [] and cur = ref None and batch = ref [] in
  let end_batch () =
    match !cur with Some (n, bs) when !batch <> [] -> cur := Some (n, List.rev !batch :: bs); batch := [] | _ -> () in
  let close () =
    end_batch ();
    match !cur with Some (n, bs) -> cases := { name = n; batches = List.rev bs } :: !cases | None -> () in
  while !pos < String.length s do
    match take 1 with
    | "C" -> close (); let n = byte () in cur := Some (take n, [])
    | "B" -> end_batch ()
    | "F" ->
        let ns = u16 (take 2) 0 in
        let slots = List.init ns (fun _ ->
            let raw = take slot in
            let l = take 4 in
            let len = u16 l 0 lor (u16 l 2 lsl 16) in
            (raw, take len)) in
        if !cur = None then failwith "frame before case";
        batch := { slots } :: !batch
    | k -> failwith (Printf.sprintf "%s: bad record %S at %d" path k (!pos - 1))
  done;
  close ();
  List.rev !cases

let put_u16 b n = Buffer.add_char b (Char.chr (n land 0xff)); Buffer.add_char b (Char.chr ((n lsr 8) land 0xff))
let put_u32 b n = put_u16 b (n land 0xffff); put_u16 b ((n lsr 16) land 0xffff)

let write_capture ?(format = rx_format) path cases =
  let b = Buffer.create (1 lsl 20) in
  Buffer.add_string b (fst format);
  List.iter (fun c ->
      Buffer.add_char b 'C'; Buffer.add_char b (Char.chr (String.length c.name)); Buffer.add_string b c.name;
      List.iter (fun fs ->
          List.iter (fun f ->
              Buffer.add_char b 'F'; put_u16 b (List.length f.slots);
              List.iter (fun (raw, data) -> Buffer.add_string b raw; put_u32 b (String.length data); Buffer.add_string b data)
                f.slots) fs;
          Buffer.add_char b 'B') c.batches) cases;
  let oc = open_out_bin path in
  Buffer.output_buffer oc b;
  close_out oc

(* ---- checksums ---- *)

let sum16 ?(init = 0) s off len =
  let acc = ref init in
  let i = ref off in
  while !i + 1 < off + len do
    acc := !acc + (Char.code s.[!i] lsl 8) + Char.code s.[!i + 1];
    i := !i + 2
  done;
  if !i < off + len then acc := !acc + (Char.code s.[!i] lsl 8);
  let a = ref !acc in
  while !a > 0xffff do a := (!a land 0xffff) + (!a lsr 16) done;
  !a

(* both are right: the IPv4 header's sums to 0xffff, and the TCP segment's
   with its pseudo-header *)
let ipv4_ok d = sum16 d 14 ((Char.code d.[14] land 0xf) * 4) = 0xffff

let tcp_ok d =
  let ihl = (Char.code d.[14] land 0xf) * 4 in
  let tot = be16 d 16 in
  let tl = tot - ihl in
  let ph = sum16 d 26 8 + 6 + tl in
  sum16 ~init:ph d (14 + ihl) tl = 0xffff

(* the checksum fields set anew (IPv4's, then TCP's) *)
let fix_sums b =
  let ihl = (Char.code (Bytes.get b 14) land 0xf) * 4 in
  set16 b 24 0;
  set16 b 24 (lnot (sum16 (Bytes.to_string b) 14 ihl) land 0xffff);
  let tot = be16 (Bytes.to_string b) 16 in
  let tl = tot - ihl in
  set16 b (14 + ihl + 16) 0;
  let s = Bytes.to_string b in
  set16 b (14 + ihl + 16) (lnot (sum16 ~init:(sum16 s 26 8 + 6 + tl) s (14 + ihl) tl) land 0xffff)


let with_sums d = let b = Bytes.of_string d in fix_sums b; Bytes.to_string b

(* the checksum left blank: the pseudo-header's sum in its field *)
let blank d =
  let ihl = (Char.code d.[14] land 0xf) * 4 in
  let b = Bytes.of_string d in
  set16 b (14 + ihl + 16) (sum16 d 26 8 + 6 + (be16 d 16 - ihl) |> fun x -> (x land 0xffff) + (x lsr 16));
  Bytes.to_string b

(* ---- TCP frames ---- *)

let ip_header d = (Char.code d.[14] land 0xf) * 4
let tcp_header d = (Char.code d.[14 + ip_header d + 12] lsr 4) * 4

(* the length of all the headers, and of the payload *)
let headers d = 14 + ip_header d + tcp_header d
let payload d = be16 d 16 + 14 - headers d

(* A TCP frame, both checksums right. *)
let tcp_frame ?(tos = 0) ?(ttl = 64) ?(df = true) ?(id = 0) ?(window = 501) ?(urgent = 0) ?(ip_options = "") ?(options = "")
    ~macs:(dst_mac, src_mac) ~src ~dst ~sport ~dport ~seq ~ack ~flags payload =
  let ihl = 20 + String.length ip_options and thl = 20 + String.length options in
  let b = Bytes.make (14 + ihl + thl + String.length payload) '\000' in
  let put o s = Bytes.blit_string s 0 b o (String.length s) in
  put 0 (Macaddr.to_octets dst_mac); put 6 (Macaddr.to_octets src_mac);
  set16 b 12 0x0800;
  Bytes.set_uint8 b 14 (0x40 lor (ihl / 4)); Bytes.set_uint8 b 15 tos;
  set16 b 16 (ihl + thl + String.length payload); set16 b 18 id; set16 b 20 (if df then 0x4000 else 0);
  Bytes.set_uint8 b 22 ttl; Bytes.set_uint8 b 23 6;
  put 26 (Ipaddr.V4.to_octets src); put 30 (Ipaddr.V4.to_octets dst); put 34 ip_options;
  let t = 14 + ihl in
  set16 b t sport; set16 b (t + 2) dport; set32 b (t + 4) seq; set32 b (t + 8) ack;
  Bytes.set_uint8 b (t + 12) (thl / 4 * 16); Bytes.set_uint8 b (t + 13) flags; set16 b (t + 14) window; set16 b (t + 18) urgent;
  put (t + 20) options; put (t + thl) payload;
  fix_sums b;
  Bytes.to_string b

(* The TCP options of frame [d]: offset, length *)
let options d =
  let ihl = (Char.code d.[14] land 0xf) * 4 in
  let thl = (Char.code d.[14 + ihl + 12] lsr 4) * 4 in
  (14 + ihl + 20, thl - 20)

(* ---- UDP, ICMP and IP fragments ---- *)

(* the UDP checksum is right, or left out *)
let udp_ok d =
  let t = 14 + ip_header d and len = be16 d 16 - ip_header d in
  be16 d (t + 6) = 0 || sum16 ~init:(sum16 d 26 8 + 17 + len) d t len = 0xffff

(* A UDP datagram and an ICMP echo message, as the payload of an IP packet *)
let udp ~src ~dst ~sport ~dport data =
  let len = 8 + String.length data in
  let b = Bytes.make len '\000' in
  set16 b 0 sport; set16 b 2 dport; set16 b 4 len;
  Bytes.blit_string data 0 b 8 (String.length data);
  let pseudo = sum16 (Ipaddr.V4.to_octets src ^ Ipaddr.V4.to_octets dst) 0 8 + 17 + len in
  let s = lnot (sum16 ~init:pseudo (Bytes.to_string b) 0 len) land 0xffff in
  set16 b 6 (if s = 0 then 0xffff else s);
  Bytes.to_string b

let echo ~typ ~id ~seq data =
  let b = Bytes.make (8 + String.length data) '\000' in
  Bytes.set_uint8 b 0 typ; set16 b 4 id; set16 b 6 seq;
  Bytes.blit_string data 0 b 8 (String.length data);
  set16 b 2 (lnot (sum16 (Bytes.to_string b) 0 (Bytes.length b)) land 0xffff);
  Bytes.to_string b

(* The frames of an IP packet on a link of [link] bytes, cut as Linux's
   ip_fragment does it: all but the last of a multiple of 8 bytes *)
let ipv4_frames ?(link = 1500) ?(ttl = 64) ?(df = false) ?(id = 1) ?(ip_options = "") ~macs:(dst_mac, src_mac) ~src ~dst ~proto
    payload =
  let ihl = 20 + String.length ip_options in
  let rec go at =
    let left = String.length payload - at in
    let last = left <= link - ihl in
    let n = if last then left else (link - ihl) land lnot 7 in
    let b = Bytes.make (14 + ihl + n) '\000' in
    let put o s = Bytes.blit_string s 0 b o (String.length s) in
    put 0 (Macaddr.to_octets dst_mac); put 6 (Macaddr.to_octets src_mac);
    set16 b 12 0x0800;
    Bytes.set_uint8 b 14 (0x40 lor (ihl / 4));
    set16 b 16 (ihl + n); set16 b 18 id;
    set16 b 20 ((if df then 0x4000 else 0) lor (if last then 0 else 0x2000) lor (at / 8));
    Bytes.set_uint8 b 22 ttl; Bytes.set_uint8 b 23 proto;
    put 26 (Ipaddr.V4.to_octets src); put 30 (Ipaddr.V4.to_octets dst); put 34 ip_options;
    put (14 + ihl) (String.sub payload at n);
    set16 b 24 (lnot (sum16 (Bytes.to_string b) 14 ihl) land 0xffff);
    Bytes.to_string b :: (if last then [] else go (at + n)) in
  go 0

(* The payload of the IP packet that [frames] are, in any order: None if
   there is a hole or an overlap in it, or no end *)
let reassembled frames =
  let at d = (be16 d 20 land 0x1fff) * 8 and len d = be16 d 16 - ip_header d in
  let rec go next = function
    | d :: rest when at d = next ->
        let p = String.sub d (14 + ip_header d) (len d) in
        if be16 d 20 land 0x2000 <> 0 then Option.map (fun l -> p :: l) (go (next + len d) rest)
        else if rest = [] then Some [ p ]
        else None
    | _ -> None in
  Option.map (String.concat "") (go 0 (List.sort (fun a b -> compare (at a) (at b)) frames))

(* where a SACK option of two or more blocks starts, if [d] has one *)
let sack_blocks d =
  let o, n = options d in
  let rec go i =
    if i >= o + n then None
    else
      match Char.code d.[i] with
      | 0 -> None
      | 1 -> go (i + 1)
      | 5 when i + 1 < o + n && Char.code d.[i + 1] >= 18 -> Some (i, (Char.code d.[i + 1] - 2) / 8)
      | _ when i + 1 < o + n && Char.code d.[i + 1] >= 2 -> go (i + Char.code d.[i + 1])
      | _ -> None
  in
  go o

(* the blocks of such an option in reverse order *)
let reverse_sack d =
  match sack_blocks d with
  | None -> d
  | Some (i, k) ->
      let b = Bytes.of_string d in
      for j = 0 to k - 1 do
        Bytes.blit_string d (i + 2 + (8 * (k - 1 - j))) b (i + 2 + (8 * j)) 8
      done;
      fix_sums b;
      Bytes.to_string b

(* What the firewall is to make of a TCP frame, as its slow path would
   marshal it (the fast path's promise): other MACs, the address and port
   translated if given, the TTL less one if the frame was [routed] by the
   NAT, TOS and the TCP header's reserved bits, CWR and ECE cleared. *)
let translated ~macs:(dst_mac, src_mac) ?src ?sport ?dst ?dport ?(routed = true) d =
  let b = Bytes.of_string d in
  let t = 14 + ip_header d in
  let put o f = function Some v -> f b o v | None -> () in
  let address b o ip = Bytes.blit_string (Ipaddr.V4.to_octets ip) 0 b o 4 in
  Bytes.blit_string (Macaddr.to_octets dst_mac) 0 b 0 6;
  Bytes.blit_string (Macaddr.to_octets src_mac) 0 b 6 6;
  Bytes.set b 15 '\000';
  if routed then Bytes.set b 22 (Char.chr (Char.code d.[22] - 1));
  put 26 address src; put 30 address dst;
  put t set16 sport; put (t + 2) set16 dport;
  Bytes.set b (t + 12) (Char.chr (Char.code d.[t + 12] land 0xf0));
  Bytes.set b (t + 13) (Char.chr (Char.code d.[t + 13] land 0x3f));
  if Char.code d.[t + 13] land 0x20 = 0 then set16 b (t + 18) 0;
  fix_sums b;
  Bytes.to_string b

(* Linux's tcp_gso_segment for TCPv4 (no FIXEDID): each segment the
   headers again, its sequence number, the IP id the first's plus its
   index, PSH and FIN on the last only, both checksums anew *)
let cut ~mss d =
  let ihl = (Char.code d.[14] land 0xf) * 4 in
  let thl = (Char.code d.[14 + ihl + 12] lsr 4) * 4 in
  let hl = 14 + ihl + thl in
  let total = String.length d - hl in
  let id0 = be16 d 18 and seq0 = be32 d (14 + ihl + 4) in
  let flags = Char.code d.[14 + ihl + 13] in
  let rec go i off acc =
    if off >= total then List.rev acc
    else
      let len = min mss (total - off) in
      let b = Bytes.create (hl + len) in
      Bytes.blit_string d 0 b 0 hl;
      Bytes.blit_string d (hl + off) b hl len;
      set16 b 16 (ihl + thl + len);
      set16 b 18 ((id0 + i) land 0xffff);
      let seq = (seq0 + off) land 0xffff_ffff in
      set16 b (14 + ihl + 4) (seq lsr 16);
      set16 b (14 + ihl + 6) (seq land 0xffff);
      let last = off + len >= total in
      Bytes.set b (14 + ihl + 13) (Char.chr (if last then flags else flags land lnot 0x09));
      fix_sums b;
      go (i + 1) (off + len) (Bytes.to_string b :: acc)
  in
  go 0 0 []

(* each connection's (client port's) payload, in order, and whether every
   sequence number followed the last of its connection or went back (a
   retransmission, or the netvm's own order) as the netvm's did *)
let streams frames =
  let t = Hashtbl.create 4 in
  List.iter (fun d ->
      if String.length d >= 54 && Char.code d.[23] = 6 then begin
        let ihl = (Char.code d.[14] land 0xf) * 4 in
        let thl = (Char.code d.[14 + ihl + 12] lsr 4) * 4 in
        let port = be16 d (14 + ihl + 2) in
        let seq = be32 d (14 + ihl + 4) in
        let p = String.sub d (14 + ihl + thl) (be16 d 16 - ihl - thl) in
        let b, seqs = match Hashtbl.find_opt t port with Some x -> x | None -> (Buffer.create 4096, ref []) in
        Buffer.add_string b p;
        if p <> "" then seqs := (seq, String.length p) :: !seqs;
        Hashtbl.replace t port (b, seqs)
      end) frames;
  (* the sequence numbers as runs: consecutive segments merged *)
  let runs l =
    List.fold_left (fun acc (s, n) ->
        match acc with
        | (s0, n0) :: r when (s0 + n0) land 0xffff_ffff = s -> (s0, n0 + n) :: r
        | _ -> (s, n) :: acc) [] (List.rev l) |> List.rev in
  List.sort compare (Hashtbl.fold (fun port (b, seqs) acc -> (port, Buffer.contents b, runs !seqs) :: acc) t [])

(* where two frames first differ, for a message *)
let first_diff a b =
  let n = min (String.length a) (String.length b) in
  let rec go i = if i = n then if String.length a = String.length b then "same" else Printf.sprintf "lengths %d and %d" (String.length a) (String.length b)
    else if a.[i] <> b.[i] then Printf.sprintf "byte %d: %02x, not %02x" i (Char.code a.[i]) (Char.code b.[i]) else go (i + 1) in
  go 0
