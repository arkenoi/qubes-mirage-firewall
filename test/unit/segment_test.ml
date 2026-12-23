(* Segment.tcp: every segment fits, the payload comes through whole and in
   order, sequence numbers advance by it, PSH and FIN only on the last, the
   IPv4 id counts up, and each segment marshals. Then a client's aggregated
   frames (--client-gso): which ones are taken, and that both ways to cut
   them make the segments Linux's tcp_gso_segment makes of them, byte for
   byte. *)

let failures = ref 0
let check name ok =
  Printf.printf "%s %s\n%!" (if ok then "PASS" else "FAIL") name;
  if not ok then incr failures

let mac = Macaddr.of_string_exn
let macs = (mac "fe:ff:ff:ff:ff:ff", mac "00:16:3e:5e:6c:14")
let client = Ipaddr.V4.of_string_exn "10.137.0.20" and server = Ipaddr.V4.of_string_exn "192.0.2.10"
let tcp_frame = Wire.tcp_frame ~macs ~src:client ~dst:server ~sport:30000 ~dport:443
let string_of = Cstruct.to_string

(* What the firewall takes a client's aggregated frame for. *)
let aggregated ?(blank = true) ?(gso_size = 1448) frame =
  Result.map string_of (Segment.aggregated (Cstruct.of_string frame) ~blank ~gso_size)

let set o v frame = let b = Bytes.of_string frame in Bytes.set_uint8 b o v; Bytes.to_string b
let get frame o = Char.code frame.[o]

(* the same frame with the IPv4 header's checksum right again *)
let ip_sum frame = let b = Bytes.of_string (Wire.with_sums frame) in
  Bytes.blit_string frame (14 + Wire.ip_header frame) b (14 + Wire.ip_header frame) (String.length frame - 14 - Wire.ip_header frame);
  Bytes.to_string b

let limits () =
  let f = tcp_frame ~seq:1 ~ack:2 ~flags:0x18 (String.init 5000 (fun i -> Char.chr (i * 7 land 0xff))) in
  let ip f = String.sub f 14 (Wire.be16 f 16) in
  let taken ?blank ?gso_size ?(as_ = f) frame = aggregated ?blank ?gso_size frame = Ok (ip (Wire.blank as_)) in
  let refused ?blank ?gso_size why frame =
    match aggregated ?blank ?gso_size frame with r -> r = Error why | exception Invalid_argument _ -> false in
  let cases = [
    ("a blank checksum", taken (Wire.blank f));
    ("a blank checksum with the field left 0", taken (set 50 0 (set 51 0 f)));
    ("the pseudo-header's sum, not said to be blank", taken ~blank:false (Wire.blank f));
    ("a full checksum", taken ~blank:false f);
    ("a full checksum, off by one", refused ~blank:false "a wrong TCP checksum" (set 51 (get f 51 lxor 1) f));
    ("a full checksum over a payload with a bit changed", refused ~blank:false "a wrong TCP checksum" (set 3000 (get f 3000 lxor 4) f));
    ("padding", taken (Wire.blank f ^ "padding"));
    ("don't-fragment not set", let g = ip_sum (set 20 0 f) in taken ~as_:g (Wire.blank g));
    ("the reserved flag set", let g = ip_sum (set 20 0xc0 f) in taken ~as_:g (Wire.blank g));
    ("IPv4 options", let g = tcp_frame ~ip_options:"\x94\x04\x00\x00" ~seq:1 ~ack:2 ~flags:0x10 (String.make 3000 'x') in taken ~as_:g (Wire.blank g));
    ("a TCP header of 60 bytes", let g = tcp_frame ~options:(String.make 40 '\001') ~seq:1 ~ack:2 ~flags:0x10 (String.make 3000 'x') in taken ~as_:g (Wire.blank g));
    ("one byte of payload", let g = tcp_frame ~seq:1 ~ack:2 ~flags:0x10 "x" in taken ~as_:g (Wire.blank g));
    ("no payload", refused "it has no payload" (tcp_frame ~seq:1 ~ack:2 ~flags:0x10 ""));
    ("53 bytes", refused "it is not IPv4" (String.sub f 0 53));
    ("ARP's type", refused "it is not IPv4" (set 13 6 f));
    ("IPv6's type", refused "it is not IPv4" (set 12 0x86 (set 13 0xdd f)));
    ("version 6", refused "a bad IPv4 header" (ip_sum (set 14 0x65 f)));
    ("an IPv4 header of 16 bytes", refused "a bad IPv4 header" (set 14 0x44 f));
    ("a header checksum off by one", refused "a bad IPv4 header" (set 25 (get f 25 lxor 1) f));
    ("a byte less than the length says", refused "a bad IPv4 header" (String.sub f 0 (String.length f - 1)));
    ("a length of 39, less than both headers", refused "a bad IPv4 header" (ip_sum (set 16 0 (set 17 39 f))));
    ("a length that ends within the TCP header", refused "a bad IPv4 header" (ip_sum (set 16 0 (set 17 25 f))));
    ("more fragments", refused "it is a fragment" (ip_sum (set 20 0x20 f)));
    ("a fragment's offset", refused "it is a fragment" (ip_sum (set 21 1 f)));
    ("UDP", refused "it is not TCP" (ip_sum (set 23 17 f)));
    ("a TCP header of 16 bytes", refused "a bad TCP header" (set 46 0x40 f));
    ("a TCP header longer than the packet",
     refused "a bad TCP header" (let g = tcp_frame ~seq:1 ~ack:2 ~flags:0x10 "xxx" in set 46 0x60 g));
    ("SYN", refused "it has SYN, RST or URG set" (set 47 0x12 f));
    ("RST", refused "it has SYN, RST or URG set" (set 47 0x14 f));
    ("URG", refused "it has SYN, RST or URG set" (set 47 0x30 f));
    ("ECE and CWR", taken ~as_:(set 47 0xd8 f) (Wire.blank (set 47 0xd8 f)));
    ("segments of 48 bytes", taken ~gso_size:48 (Wire.blank f));
    ("segments of 47 bytes", refused ~gso_size:47 "its segments are too small" (Wire.blank f));
    (let g = tcp_frame ~seq:1 ~ack:2 ~flags:0x10 (String.make 65495 'x') in
     ("65,535 bytes of IPv4", taken ~as_:g (Wire.blank g))) ] in
  let wrong = List.filter_map (fun (name, ok) -> if ok then None else Some name) cases in
  check (Printf.sprintf "aggregated: %d frames at the limits taken or refused%s" (List.length cases)
           (if wrong = [] then "" else ", but not: " ^ String.concat "; " wrong)) (wrong = []);
  (* a pseudo-header that adds up to 0xffff, which no carry turns into 0 *)
  let g =
    let f = tcp_frame ~seq:1 ~ack:2 ~flags:0x10 (String.make 3000 'x') in
    let sum = Wire.be16 (Wire.blank f) 50 in
    let b = Bytes.of_string f in
    let low = Wire.be16 f 32 + 0xffff - sum in
    Wire.set16 b 32 ((low land 0xffff) + (low lsr 16));
    Wire.with_sums (Bytes.to_string b) in
  let sum frame = match aggregated ~blank:false frame with Ok ip -> Wire.be16 ip 36 | Error _ -> -1 in
  check (Printf.sprintf "aggregated: a pseudo-header's sum of 0xffff (%#x, %#x from a full checksum)" (sum (Wire.blank g)) (sum g))
    (Wire.be16 (Wire.blank g) 50 = 0xffff && sum (Wire.blank g) = 0xffff && sum g = 0xffff);
  check "mss: the sender's, what the link leaves, not below 48"
    (List.for_all (fun ((gso_size, mtu, headers), r) -> Segment.mss ~gso_size ~mtu ~headers = r)
       [ ((1448, 1500, 52), 1448); ((1460, 1500, 52), 1448); ((1460, 1500, 40), 1460); ((65535, 1500, 40), 1460);
         ((536, 1500, 40), 536); ((536, 576, 80), 496); ((1448, 100, 80), 48); ((48, 1500, 40), 48) ])

let random_frames () =
  let frames = 4_000 in
  let slow_wrong = ref 0 and fast_wrong = ref 0 and segments = ref 0 and refused = ref 0 and concurrent = ref 0 in
  let sizes = [| 48; 100; 536; 1000; 1379; 1440; 1448; 1460 |] in
  for _ = 1 to frames do
    let options = match Random.int 4 with
      | 0 -> "" | 1 -> "\001\001\008\010\000\000\000\001\000\000\000\002"
      | 2 -> "\001\001\008\010\000\000\000\001\000\000\000\002\001\001\005\010\001\002\003\004\001\002\003\009"
      | _ -> "\001\001\008\010\000\000\000\001\000\000\000\002\253\028" ^ String.init 26 (fun _ -> Char.chr (Random.int 256)) in
    let mss = if Random.int 3 = 0 then 48 + Random.int 1413 else sizes.(Random.int 8) in
    let most = 65535 - 40 - String.length options in
    let plen = match Random.int 6 with
      | 0 -> min most (mss * (1 + Random.int (most / mss))) (* full segments *)
      | 1 -> most
      | 2 -> 1 + Random.int (2 * mss)
      | _ -> 1 + Random.int most in
    let near_wrap r = if Random.int 3 = 0 then r - Random.int 0xffff else Random.full_int r in
    let f = tcp_frame ~options ~seq:(near_wrap 0x1_0000_0000) ~ack:(Random.bits ()) ~id:(near_wrap 0x10000)
        ~df:(Random.bool ()) ~flags:(0x10 lor (if Random.bool () then 8 else 0) lor (if Random.int 10 = 0 then 1 else 0))
        (String.init plen (fun _ -> Char.unsafe_chr (Random.bits () land 0xff))) in
    let want = List.map (fun s -> String.sub s 14 (String.length s - 14)) (Wire.cut ~mss f) in
    let blanks = List.map (fun s -> String.sub (Wire.blank ("              " ^ s)) 14 (String.length s)) want in
    match Segment.aggregated (Cstruct.of_string (if Random.bool () then f else Wire.blank f)) ~blank:false ~gso_size:mss with
    | Error _ -> incr refused
    | Ok ip ->
      (* the slow path's: parsed, cut, each marshalled *)
      let slow = ref [] in
      let packet = match Nat_packet.of_ipv4_packet (Fragments.Cache.empty 1024) ~now:0L (Cstruct.of_string (Cstruct.to_string ip)) with
        | _, Ok (Some p) -> p | _ -> failwith "of_ipv4_packet" in
      ignore (Segment.iter_s packet ~mss (fun p ->
          let out = Cstruct.create (mss + 80) (* zeroed, as the marshallers expect *) in
          (match Nat_packet.into_cstruct p out with
           | Ok (n, []) -> slow := Cstruct.to_string out ~len:n :: !slow
           | _ -> ());
          Lwt.return_unit));
      if List.rev !slow <> want then incr slow_wrong;
      (* the fast path's: in place, one at a time *)
      let fast = ref [] and full = ref [] and busy = ref false in
      let sent = Segment.in_place ip ~len:(Cstruct.length ip) ~mss (fun s ~len ->
          if !busy then incr concurrent;
          busy := true;
          Lwt.bind (Lwt.pause ()) (fun () ->
              busy := false;
              fast := Cstruct.to_string s ~len :: !fast;
              Fast_path.complete (Cstruct.shift s 20) ~len:(len - 20);
              full := Cstruct.to_string s ~len :: !full;
              Lwt.return_unit)) in
      while Lwt.is_sleeping sent do Lwt.wakeup_paused () done;
      if List.rev !fast <> blanks || List.rev !full <> want then incr fast_wrong;
      segments := !segments + List.length want
  done;
  check (Printf.sprintf "a client's aggregated frames: %d cut into %d segments, as tcp_gso_segment cuts them: %d refused, %d cut \
                         otherwise by the slow path, %d by the fast path, %d segments before the one before was sent"
           (frames - !refused) !segments !refused !slow_wrong !fast_wrong !concurrent)
    (!refused = 0 && !slow_wrong = 0 && !fast_wrong = 0 && !concurrent = 0)

let () =
  Random.init 3;
  let bad = ref 0 and cut = ref 0 in
  for _ = 1 to 20_000 do
    let plen = Random.int 65000 in
    let payload = Cstruct.of_string (String.init plen (fun _ -> Char.chr (Random.int 256))) in
    let options = match Random.int 3 with 0 -> [] | 1 -> [ Tcp.Options.Noop; Tcp.Options.Noop; Tcp.Options.Timestamp (1l, 2l) ] | _ -> [ Tcp.Options.Timestamp (5l, 6l) ] in
    let psh = Random.bool () and fin = Random.int 10 = 0 in
    let seq = Int32.of_int (Random.bits ()) in
    let tcp = { Tcp.Tcp_packet.urg = false; ack = true; psh; rst = false; syn = false; fin; window = 501; options;
                sequence = Tcp.Sequence.of_int32 seq; ack_number = Tcp.Sequence.of_int32 9l;
                src_port = 443; dst_port = 40000 } in
    let ip = { Ipv4_packet.src = Ipaddr.V4.of_string_exn "185.220.101.1"; dst = Ipaddr.V4.of_string_exn "10.137.0.20";
               id = Random.int 65536; off = 0x4000; ttl = 63; proto = 6; options = Cstruct.empty } in
    let p : Nat_packet.t = `IPv4 (ip, `TCP (tcp, payload)) in
    let max_len = 1500 in
    match Segment.tcp p ~max_len with
    | None -> if Nat_packet.length p > max_len then incr bad
    | Some segs ->
      incr cut;
      let n = List.length segs in
      let ok = ref (Nat_packet.length p > max_len) in
      let buf = Buffer.create plen in
      List.iteri (fun k s ->
          let (`IPv4 (ip', t)) = s in
          match t with
          | `TCP (tcp', pl) ->
            if Nat_packet.length s > max_len then ok := false;
            if Int32.compare (Tcp.Sequence.to_int32 tcp'.Tcp.Tcp_packet.sequence)
                (Int32.add seq (Int32.of_int (Buffer.length buf))) <> 0 then ok := false;
            if tcp'.psh <> (psh && k = n - 1) || tcp'.fin <> (fin && k = n - 1) then ok := false;
            if ip'.Ipv4_packet.id <> (ip.Ipv4_packet.id + k) land 0xffff then ok := false;
            Buffer.add_string buf (Cstruct.to_string pl);
            let out = Cstruct.create max_len in
            (match Nat_packet.into_cstruct s out with Ok (_, []) -> () | _ -> ok := false)
          | _ -> ok := false) segs;
      if not (!ok && Buffer.contents buf = Cstruct.to_string payload) then incr bad
  done;
  check (Printf.sprintf "segment: %d packets cut, %d wrong" !cut !bad) (!bad = 0 && !cut > 0);
  (* A link narrower than 576 bytes, IPv4's minimum datagram size, is not
     cut for: at an MTU the client chose to be tiny, one 64 KB packet would
     make thousands of segments. *)
  let big =
    let tcp = { Tcp.Tcp_packet.urg = false; ack = true; psh = true; rst = false; syn = false; fin = false;
                window = 501; options = []; sequence = Tcp.Sequence.of_int32 1l;
                ack_number = Tcp.Sequence.of_int32 9l; src_port = 443; dst_port = 40000 } in
    let ip = { Ipv4_packet.src = Ipaddr.V4.of_string_exn "185.220.101.1"; dst = Ipaddr.V4.of_string_exn "10.137.0.20";
               id = 1; off = 0x4000; ttl = 63; proto = 6; options = Cstruct.empty } in
    (`IPv4 (ip, `TCP (tcp, Cstruct.create 60000)) : Nat_packet.t) in
  let segments max_len = match Segment.tcp big ~max_len with None -> 0 | Some l -> List.length l in
  check (Printf.sprintf "segment: no cut below 576 bytes (%d segments at 575, %d at 48)" (segments 575) (segments 48))
    (segments 575 = 0 && segments 48 = 0);
  check (Printf.sprintf "segment: cut at 576 (%d segments)" (segments 576)) (segments 576 = 112);
  limits ();
  random_frames ();
  exit (if !failures = 0 then 0 else 1)
