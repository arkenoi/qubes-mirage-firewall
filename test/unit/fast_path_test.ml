(* Fast_path against the slow path on random packets: whenever the fast
   path takes a packet, its bytes must equal what the slow path
   (Nat_packet.of_ipv4_packet, the NAT translation, Nat_packet.into_cstruct
   into a cleared buffer) sends, which is also what the fast path sent
   when it recomputed both checksums in full; and it must never take a
   packet the slow path does not translate. Random header bits (TOS and
   ECN, every TCP flag, the reserved bits and NS, the urgent pointer), TCP
   option layouts valid and not, odd lengths, link padding, TTL 0 and 1,
   fragments, IP options, unknown flows, wrong IPv4 header checksums.

   And every checksum state a sender can give (Netif.Csum): a right full
   checksum, flagged validated or not, comes out byte for byte the slow
   path's, flagged as it came; a blank one (the pseudo-header sum) comes
   out, once completed, the slow path's too, flagged blank for a peer that
   takes that and completed for one that does not; a wrong full checksum
   comes out with the rest of the packet the slow path's and its checksum
   exactly as wrong as it came (the documented difference: the slow path
   repairs it). *)

let failures = ref 0
let check name ok =
  Printf.printf "%s %s\n%!" (if ok then "PASS" else "FAIL") name;
  if not ok then incr failures

let ip = Ipaddr.V4.of_string_exn
let fw = ip "10.137.0.5"
let client = ip "10.137.0.20"
let server = ip "185.220.101.7"

let option_layouts = [|
  "";
  "\001\001\008\010TSVALECR";
  "\008\010TSVALECR\000\000";
  "\001\001\005\010LEFTRGHT";
  "\001\001\008\010TSVALECR\001\001\005\018LEFTRGHTLEFTRGHT";
  "\002\004\005\180\001\003\003\007";
  "\004\002\001\001";
  "\030\004ab";
  "\000\000\000\000";
  "\008\010TSVALECR\000\007";
  "\001\001\008\011TSVALECRX\000\000\000";
  "\001\001\001\008";
  "\001\002\003\004";
  "\005\012LEFTRGHTXY";
  (* MSS below mirage-tcpip's floor of 88, which the slow path's parser
     rejects, and the floor itself *)
  "\002\004\000\087";
  "\002\004\000\000";
  "\002\004\000\088";
|]

let rand_string n = String.init n (fun _ -> Char.chr (Random.int 256))

let random_packet ~src ~dst ~sport ~dport =
  let opts =
    let o = option_layouts.(Random.int (Array.length option_layouts)) in
    if Random.int 4 = 0 then rand_string (4 * Random.int 4) else o in
  let opts = if String.length opts mod 4 <> 0 then opts ^ String.make (4 - String.length opts mod 4) '\000' else opts in
  let ip_opts = if Random.int 50 = 0 then "\001\001\001\000" else "" in
  let ihl = 20 + String.length ip_opts in
  let thl = 20 + String.length opts in
  let plen = Random.int 1460 in
  let tot = ihl + thl + plen in
  let pad = if Random.int 5 = 0 then Random.int 20 else 0 in
  let b = Cstruct.create (tot + pad) in
  for k = tot to tot + pad - 1 do Cstruct.set_uint8 b k (Random.int 256) done;
  Cstruct.set_uint8 b 0 (0x40 lor (ihl / 4));
  Cstruct.set_uint8 b 1 (if Random.bool () then Random.int 256 else 0);
  Cstruct.BE.set_uint16 b 2 tot;
  Cstruct.BE.set_uint16 b 4 (Random.int 65536);
  Cstruct.BE.set_uint16 b 6
    (match Random.int 20 with 0 -> 0x2000 | 1 -> 0x0010 | 2 -> 0x8000 lor 0x4000 | 3 | 4 -> 0 | _ -> 0x4000);
  Cstruct.set_uint8 b 8 (match Random.int 20 with 0 -> 0 | 1 -> 1 | _ -> 64);
  Cstruct.set_uint8 b 9 6;
  Cstruct.BE.set_uint32 b 12 (Ipaddr.V4.to_int32 src);
  Cstruct.BE.set_uint32 b 16 (Ipaddr.V4.to_int32 dst);
  Cstruct.blit_from_string ip_opts 0 b 20 (String.length ip_opts);
  Cstruct.BE.set_uint16 b 10 (Tcpip_checksum.ones_complement (Cstruct.sub b 0 ihl));
  let t = Cstruct.shift b ihl in
  Cstruct.BE.set_uint16 t 0 sport; Cstruct.BE.set_uint16 t 2 dport;
  Cstruct.BE.set_uint32 t 4 (Int32.of_int (Random.bits ()));
  Cstruct.BE.set_uint32 t 8 (Int32.of_int (Random.bits ()));
  Cstruct.set_uint8 t 12 (((thl / 4) lsl 4) lor (if Random.int 8 = 0 then Random.int 16 else 0));
  Cstruct.set_uint8 t 13 (if Random.bool () then Random.int 256 else 0x10);
  Cstruct.BE.set_uint16 t 14 (Random.int 65536);
  Cstruct.BE.set_uint16 t 18 (if Random.int 4 = 0 then Random.int 65536 else 0);
  Cstruct.blit_from_string opts 0 t 20 (String.length opts);
  Cstruct.blit_from_string (rand_string plen) 0 t thl plen;
  (* a valid checksum; a zero one stands for a wrong one *)
  if Random.int 10 <> 0 then
    Cstruct.BE.set_uint16 t 16
      (Tcpip_checksum.ones_complement_list
         [ Ipv4_packet.Marshal.pseudoheader ~src ~dst ~proto:`TCP (thl + plen); Cstruct.sub t 0 (thl + plen) ]);
  (* now and then a wrong IPv4 header checksum *)
  if Random.int 50 = 0 then Cstruct.BE.set_uint16 b 10 (Cstruct.BE.get_uint16 b 10 lxor (1 + Random.int 0xfffe));
  b

let c_none = Netif.Csum.none and c_valid = Netif.Csum.validated and c_blank = Netif.Csum.blank

(* An IPv4 packet's TCP segment: one's-complement sum over it and its
   pseudo-header, 0xffff iff the checksum is right *)
let segment p =
  let len = Cstruct.BE.get_uint16 p 2 and ihl = (Cstruct.get_uint8 p 0 land 15) * 4 in
  Cstruct.sub p ihl (len - ihl)
let pseudo_of p len =
  Ipv4_packet.Marshal.pseudoheader ~src:(Ipaddr.V4.of_int32 (Cstruct.BE.get_uint32 p 12))
    ~dst:(Ipaddr.V4.of_int32 (Cstruct.BE.get_uint32 p 16)) ~proto:`TCP len
let residual p =
  let t = segment p in
  lnot (Tcpip_checksum.ones_complement_list [ pseudo_of p (Cstruct.length t); t ]) land 0xffff
(* the field a Linux sender with checksum offload leaves: the folded
   pseudo-header sum, not complemented *)
let make_blank p =
  let t = segment p in
  Cstruct.BE.set_uint16 t 16 (lnot (Tcpip_checksum.ones_complement (pseudo_of p (Cstruct.length t))) land 0xffff)
(* what the receiver of a blank checksum does: completes it, the
   pseudo-header sum in place *)
let complete p =
  let t = segment p in
  Cstruct.BE.set_uint16 t 16 (Tcpip_checksum.ones_complement t)
let copy p = Cstruct.of_string (Cstruct.to_string p)

let () =
  Random.init 1;
  Nat_table.seed_hash 0x2545f491;
  let table = Nat_table.empty ~tcp_size:100 ~udp_size:10 ~icmp_size:10 in
  let syn = `IPv4 ({ Ipv4_packet.src = client; dst = server; id = 0; off = 0; ttl = 64; proto = 6; options = Cstruct.empty },
                   `TCP ({ Tcp.Tcp_packet.urg = false; ack = false; psh = false; rst = false; syn = true; fin = false;
                           window = 1; options = []; sequence = Tcp.Sequence.of_int32 0l;
                           ack_number = Tcp.Sequence.of_int32 0l; src_port = 40000; dst_port = 443 }, Cstruct.empty)) in
  (match Nat_table.add table syn fw (fun () -> Some 51234) `NAT with Ok () -> () | Error _ -> failwith "add");
  (* the table for the packets of the side that [p] is from *)
  let uplink = Nat_table.(of_side Uplink table) in
  let table_for p = if Cstruct.BE.get_uint32 p 12 = Ipaddr.V4.to_int32 client then table else uplink in
  let compare_one ?(csum = c_none) ?(blank_ok = false) p =
    let slow =
      match Nat_packet.of_ipv4_packet (Fragments.Cache.empty 1000) ~now:0L p with
      | _, Ok (Some packet) -> (
          match Nat_table.translate (table_for p) packet with
          | Ok packet' ->
            let len = Nat_packet.length packet' in
            let out = Cstruct.create len in
            (match Nat_packet.into_cstruct packet' out with
             | Ok (k, []) -> Some (Cstruct.sub out 0 k)
             | _ -> None)
          | Error _ -> None)
      | _ -> None in
    let fast =
      match Fast_path.candidate p with
      | None -> None
      | Some c -> (
          match Nat_table.lookup_tcp (table_for p) (c.Fast_path.src, c.dst, (c.src_port, c.dst_port)) with
          | None -> None
          | Some (src, dst, (src_port, dst_port)) ->
            let q = copy p in
            let out = Fast_path.rewrite q ~len:c.len ~src ~dst ~src_port ~dst_port ~csum ~blank_ok in
            Some (Cstruct.sub q 0 c.len, out)) in
    match slow, fast with
    | _, None -> `Slow
    | None, Some _ -> `Wrong
    | Some s, Some (f, out) ->
      let want = if csum = c_blank && not blank_ok then c_valid else csum in
      if out <> want then `Flag
      else begin
        if out = c_blank then complete f;
        let wrong_in = csum <> c_blank && residual p <> 0xffff in
        if wrong_in then begin
          (* the rest the slow path's, the checksum as wrong as it was *)
          if residual f <> residual p then `Differ
          else begin
            let f = copy f in
            let t = segment f in
            Cstruct.BE.set_uint16 t 16 (Cstruct.BE.get_uint16 (segment s) 16);
            if Cstruct.equal s f then `Kept_wrong else `Differ
          end
        end
        else if Cstruct.equal s f then `Equal else `Differ
      end in
  let n = try int_of_string (Sys.getenv "FAST_PATH_PACKETS") with Not_found -> 1_000_000 in
  let taken = ref 0 and slow_only = ref 0 and differ = ref 0 and wrongly_taken = ref 0 in
  let kept_wrong = ref 0 and flag = ref 0 and bad_header_taken = ref 0 and blank_taken = ref 0 in
  let first = ref "" in
  for _ = 1 to n do
    (* outbound from the client, the reply from the server, or an unknown flow *)
    let src, dst, sport, dport =
      match Random.int 10 with
      | 0 -> server, fw, 443, 51235
      | 1 | 2 | 3 | 4 -> client, server, 40000, 443
      | _ -> server, fw, 443, 51234 in
    let p = random_packet ~src ~dst ~sport ~dport in
    (* what the sender says: nothing, validated, or (its field made the
       pseudo-header sum) blank, for a peer that takes that or not *)
    let csum = match Random.int 4 with 0 -> c_valid | 1 -> c_blank | _ -> c_none in
    if csum = c_blank then make_blank p;
    let blank_ok = Random.bool () in
    let bad_header = Tcpip_checksum.ones_complement (Cstruct.sub p 0 ((Cstruct.get_uint8 p 0 land 15) * 4)) <> 0 in
    let r = compare_one ~csum ~blank_ok p in
    if bad_header && r <> `Slow then incr bad_header_taken;
    if csum = c_blank && r = `Equal then incr blank_taken;
    match r with
    | `Slow -> incr slow_only
    | `Wrong -> incr wrongly_taken
    | `Equal -> incr taken
    | `Kept_wrong -> incr taken; incr kept_wrong
    | `Flag -> incr taken; incr flag
    | `Differ ->
      incr taken; incr differ;
      if !first = "" then first := "\n    in   " ^ Ohex.encode (Cstruct.to_string (Cstruct.sub p 0 (min 64 (Cstruct.length p))))
  done;
  Printf.printf "  %d packets: %d by the fast path (%d blank, %d with a wrong checksum), %d left to the slow path\n"
    n !taken !blank_taken !kept_wrong !slow_only;
  check (Printf.sprintf "fast path: byte for byte the slow path's output, a blank checksum once completed (%d differ)%s" !differ !first) (!differ = 0);
  check (Printf.sprintf "fast path: a wrong TCP checksum stays exactly as wrong, the rest the slow path's (%d)" !kept_wrong)
    (!kept_wrong > 0 && !differ = 0);
  check (Printf.sprintf "fast path: tells the peer what the sender said, blank only if it takes that (%d wrong)" !flag) (!flag = 0);
  check (Printf.sprintf "fast path: leaves a wrong IPv4 header checksum to the slow path (%d taken)" !bad_header_taken)
    (!bad_header_taken = 0);
  check (Printf.sprintf "fast path: takes nothing the slow path does not translate (%d)" !wrongly_taken) (!wrongly_taken = 0);
  check "fast path: takes a fair share of them" (!taken > n / 5);
  (* what a Linux or mirage peer sends on an established flow, with the
     header bits the slow path clears (TOS and ECN, CWR and ECE, an urgent
     pointer without URG): always the fast path's, and still identical *)
  let missed = ref 0 and differ = ref 0 in
  for k = 1 to 20_000 do
    let plen = Random.int 1449 in
    let tot = 20 + 32 + plen in
    let p = Cstruct.create tot in
    Cstruct.set_uint8 p 0 0x45; Cstruct.set_uint8 p 1 (Random.int 256); Cstruct.BE.set_uint16 p 2 tot;
    Cstruct.BE.set_uint16 p 4 k; Cstruct.BE.set_uint16 p 6 0x4000; Cstruct.set_uint8 p 8 (1 + Random.int 255);
    Cstruct.set_uint8 p 9 6;
    Cstruct.BE.set_uint32 p 12 (Ipaddr.V4.to_int32 server); Cstruct.BE.set_uint32 p 16 (Ipaddr.V4.to_int32 fw);
    Cstruct.BE.set_uint16 p 10 (Tcpip_checksum.ones_complement (Cstruct.sub p 0 20));
    let t = Cstruct.shift p 20 in
    Cstruct.BE.set_uint16 t 0 443; Cstruct.BE.set_uint16 t 2 51234;
    Cstruct.BE.set_uint32 t 4 (Int32.of_int (Random.bits ())); Cstruct.BE.set_uint32 t 8 (Int32.of_int (Random.bits ()));
    Cstruct.set_uint8 t 12 (0x80 lor Random.int 2);
    Cstruct.set_uint8 t 13 (0x10 lor (Random.int 2 * 0x08) lor (Random.int 2 * 0x01) lor (Random.int 4 * 0x40));
    Cstruct.BE.set_uint16 t 14 (Random.int 65536); Cstruct.BE.set_uint16 t 18 (Random.int 65536);
    Cstruct.blit_from_string "\001\001\008\010" 0 t 20 4;
    Cstruct.blit_from_string (rand_string (8 + plen)) 0 t 24 (8 + plen);
    Cstruct.BE.set_uint16 t 16
      (Tcpip_checksum.ones_complement_list
         [ Ipv4_packet.Marshal.pseudoheader ~src:server ~dst:fw ~proto:`TCP (32 + plen); Cstruct.sub t 0 (32 + plen) ]);
    match compare_one p with
    | `Equal -> ()
    | `Differ | `Kept_wrong | `Flag -> incr differ
    | `Slow | `Wrong -> incr missed
  done;
  check (Printf.sprintf "fast path: ordinary segments with TOS/ECN, CWR/ECE, an urgent pointer: all taken (%d missed), identical (%d differ)" !missed !differ)
    (!missed = 0 && !differ = 0);
  (* a SYN-ACK from the server of a known flow, with an MSS option *)
  let syn_ack mss =
    let tot = 20 + 24 in
    let p = Cstruct.create tot in
    Cstruct.set_uint8 p 0 0x45; Cstruct.BE.set_uint16 p 2 tot; Cstruct.BE.set_uint16 p 6 0x4000;
    Cstruct.set_uint8 p 8 64; Cstruct.set_uint8 p 9 6;
    Cstruct.BE.set_uint32 p 12 (Ipaddr.V4.to_int32 server); Cstruct.BE.set_uint32 p 16 (Ipaddr.V4.to_int32 fw);
    Cstruct.BE.set_uint16 p 10 (Tcpip_checksum.ones_complement (Cstruct.sub p 0 20));
    let t = Cstruct.shift p 20 in
    Cstruct.BE.set_uint16 t 0 443; Cstruct.BE.set_uint16 t 2 51234;
    Cstruct.BE.set_uint32 t 4 7l; Cstruct.BE.set_uint32 t 8 1l;
    Cstruct.set_uint8 t 12 0x60; Cstruct.set_uint8 t 13 0x12; Cstruct.BE.set_uint16 t 14 64240;
    Cstruct.set_uint8 t 20 2; Cstruct.set_uint8 t 21 4; Cstruct.BE.set_uint16 t 22 mss;
    Cstruct.BE.set_uint16 t 16
      (Tcpip_checksum.ones_complement_list
         [ Ipv4_packet.Marshal.pseudoheader ~src:server ~dst:fw ~proto:`TCP 24; Cstruct.sub t 0 24 ]);
    p in
  check "fast path: a SYN-ACK with MSS 48 is left to the slow path" (compare_one (syn_ack 48) = `Slow);
  check "fast path: a SYN-ACK with MSS 87 is left to the slow path" (compare_one (syn_ack 87) = `Slow);
  check "fast path: a SYN-ACK with MSS 88 is taken, identical" (compare_one (syn_ack 88) = `Equal);
  check "fast path: a SYN-ACK with MSS 1460 is taken, identical" (compare_one (syn_ack 1460) = `Equal);
  (* the two spellings of a one's-complement zero: an output checksum of
     0x0000 (which an incremental update could get as 0xffff), and an input
     that spells its zero checksum 0xffff *)
  let ordinary () =
    let plen = 100 + Random.int 1000 in
    let tot = 20 + 20 + plen in
    let p = Cstruct.create tot in
    Cstruct.set_uint8 p 0 0x45; Cstruct.BE.set_uint16 p 2 tot; Cstruct.BE.set_uint16 p 6 0x4000;
    Cstruct.set_uint8 p 8 64; Cstruct.set_uint8 p 9 6;
    Cstruct.BE.set_uint32 p 12 (Ipaddr.V4.to_int32 server); Cstruct.BE.set_uint32 p 16 (Ipaddr.V4.to_int32 fw);
    Cstruct.BE.set_uint16 p 10 (Tcpip_checksum.ones_complement (Cstruct.sub p 0 20));
    let t = Cstruct.shift p 20 in
    Cstruct.BE.set_uint16 t 0 443; Cstruct.BE.set_uint16 t 2 51234;
    Cstruct.set_uint8 t 12 0x50; Cstruct.set_uint8 t 13 (0x10 lor Random.int 2 * 0xc0);
    Cstruct.blit_from_string (rand_string plen) 0 t 20 plen;
    p in
  let set_full p =
    let t = segment p in
    Cstruct.BE.set_uint16 t 16 0;
    Cstruct.BE.set_uint16 t 16 (Tcpip_checksum.ones_complement_list [ pseudo_of p (Cstruct.length t); t ]) in
  let zero_out = ref 0 and ffff_in = ref 0 and zero_bad = ref 0 in
  for _ = 1 to 2000 do
    let p = ordinary () in
    set_full p;
    (* the checksum the slow path gives it, C; adding C to a payload word
       makes that 0 *)
    let q = copy p in
    let c = match Fast_path.candidate q with
      | Some c -> (match Nat_table.lookup_tcp (table_for q) (c.Fast_path.src, c.dst, (c.src_port, c.dst_port)) with
          | Some (src, dst, (src_port, dst_port)) ->
            ignore (Fast_path.rewrite q ~len:c.len ~src ~dst ~src_port ~dst_port ~csum:c_none ~blank_ok:false);
            Cstruct.BE.get_uint16 (segment q) 16
          | None -> -1)
      | None -> -1 in
    if c >= 0 then begin
      let w = Cstruct.BE.get_uint16 p 40 + c in
      Cstruct.BE.set_uint16 p 40 ((w land 0xffff) + (w lsr 16));
      set_full p;
      (match compare_one p with `Equal -> incr zero_out | _ -> incr zero_bad);
      (* an input whose checksum is 0, written 0xffff instead *)
      let t = segment p in
      let w = Cstruct.BE.get_uint16 p 42 + Cstruct.BE.get_uint16 t 16 in
      Cstruct.BE.set_uint16 p 42 ((w land 0xffff) + (w lsr 16));
      set_full p;
      if Cstruct.BE.get_uint16 t 16 = 0 then begin
        Cstruct.BE.set_uint16 t 16 0xffff;
        incr ffff_in;
        if residual p <> 0xffff then incr zero_bad;
        let q = copy p in
        (match Fast_path.candidate q with
         | Some c -> (match Nat_table.lookup_tcp (table_for q) (c.Fast_path.src, c.dst, (c.src_port, c.dst_port)) with
             | Some (src, dst, (src_port, dst_port)) ->
               ignore (Fast_path.rewrite q ~len:c.len ~src ~dst ~src_port ~dst_port ~csum:c_none ~blank_ok:false);
               if residual (Cstruct.sub q 0 c.len) <> 0xffff then incr zero_bad
             | None -> incr zero_bad)
         | None -> incr zero_bad)
      end
    end else incr zero_bad
  done;
  check (Printf.sprintf "fast path: an output checksum of zero comes out 0x0000 as the slow path's (%d), an input spelling it 0xffff comes out right (%d); %d wrong"
           !zero_out !ffff_in !zero_bad) (!zero_bad = 0 && !zero_out = 2000 && !ffff_in = 2000);
  exit (if !failures = 0 then 0 else 1)
