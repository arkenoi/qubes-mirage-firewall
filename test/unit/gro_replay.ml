(* Aggregated frames from a mirage netvm, as that netvm writes them, through
   the firewall's real packet path to its clients.

   data/corenet-gro.cap holds the receive slots qubes-mirage-net's netback
   wrote for its software GRO's output (its scripts/test-gro.sh, run with
   GRO_CAPTURE=FILE, writes it: its Gro and patched netback, addressed to
   this test's uplink): every response slot in ring order, the GSO
   descriptor slots included, each 8 bytes as written, and the bytes each
   data slot's response names in its page. Here they are written into the
   firewall's uplink netfront's receive ring as they are (only a data
   slot's id becomes the id of the request it answers, which the frontend
   chose), frame by frame, as many as its posted requests take before it
   runs, into the request pages. The firewall's own netfront, fast and slow
   paths, NAT and netback then write them to a client this test plays as
   Linux's xen-netfront reads a receive ring: requests posted with the
   ring index as id, responses taken by position, the GSO descriptor and
   slot limits as xennet_get_responses, xennet_get_extras and
   xennet_set_skb_gso check them.

   gro_replay.exe [-clnogso] [-out FILE] CAPTURE
     the client takes GSO frames (feature-gso-tcpv4), or not with
     -clnogso. Each frame the client gets is checked against the netvm's,
     independently of the firewall's code: with GSO, the same frame as
     the firewall's rewrite gives it (MACs, the client's address and port,
     TTL less one, both checksums recomputed over the whole frame here),
     its first slot flagged data_validated (as the netvm flagged it) and
     not csum_blank, a descriptor exactly when it is longer than the
     link, carrying the netvm's segment size if that is from 536 up to
     the link's own and the link's otherwise; without GSO, the frames
     that fit unchanged in the same way and each longer one cut into
     segments as Linux's tcp_gso_segment cuts it at the link's size (here
     too), with both checksums right. And for both: every connection's
     payload bytes, in order, are the netvm's; Linux's netfront would take
     every frame; the uplink's receive pages all come back. With -out the
     client's receive slots are written to FILE in the same format (for
     qubes-mirage-tor's netfront test).
   gro_replay.exe -bench [-clnogso] [-mb N] CAPTURE CASE
     the firewall's cost per MB of payload of case CASE, replayed over and
     over, as pipeline.exe counts it. *)

open Lwt.Infix
module N = Dispatcher.Netif
module Eth = Dispatcher.Eth
module St = Xen_os.Stats
module A = Xen_os.Activations

let dom_nv = 0 and dom_fw = 1 and dom_cl = 2
let set_dom d = St.current := d
let now () = Mtime_clock.elapsed_ns ()

let arg_clnogso = ref false
let arg_out = ref ""
let arg_bench = ref false
let arg_mb = ref 64
let arg_level = ref 256
let anon = ref []

let speclist =
  [ ("-clnogso", Arg.Set arg_clnogso, " the client does not take GSO frames");
    ("-out", Arg.Set_string arg_out, "FILE write the client's receive slots to FILE");
    ("-bench", Arg.Set arg_bench, " the cost per MB of one case (CAPTURE CASE)");
    ("-mb", Arg.Set_int arg_mb, "N (-bench) MB of payload to replay");
    ("-level", Arg.Set_int arg_level, "N the client keeps at most N receive requests posted (256)") ]

let ip = Ipaddr.V4.of_string_exn
let mac = Macaddr.of_string_exn

(* as qubes-mirage-net's capture addresses them *)
let fw_ip = ip "10.137.0.5" and netvm_ip = ip "10.137.0.1" and client_ip = ip "10.137.0.20"
let server = ip "192.0.2.10" and server_port = 443
let nat_port k = 40001 + k
let client_port k = 30000 + k
let flows = 3
let mac_fu = mac "00:16:3e:5e:6c:05"
let mac_nvb = mac "fe:ff:ff:ff:ff:ff"
let mac_cl = mac "00:16:3e:5e:6c:14"
let mac_fcb = mac "fe:ff:ff:ff:ff:ff"
let mtu = 1500

(* ---- the capture ---- *)

type frame = { slots : (string * string) list }

(* [batches]: the frames the netvm wrote for each batch of its own uplink
   frames, in order *)
type case = { name : string; batches : frame list list }

let frames_of c = List.concat c.batches

let u16 s o = Char.code s.[o] lor (Char.code s.[o + 1] lsl 8)

let read_capture path =
  let ic = open_in_bin path in
  let s = really_input_string ic (in_channel_length ic) in
  close_in ic;
  if String.length s < 8 || String.sub s 0 8 <> "GROCAP1\n" then failwith (path ^ ": not a GROCAP1 capture");
  let pos = ref 8 in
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
            let raw = take 8 in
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

let write_capture path cases =
  let b = Buffer.create (1 lsl 20) in
  Buffer.add_string b "GROCAP1\n";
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

(* A frame's bytes, its first slot's flags and its descriptor's segment
   size (0 if none), read from its slots as a frontend reads them *)
let data_slots f =
  let rec go extras acc = function
    | [] -> List.rev acc
    | (raw, data) :: rest ->
        if extras then go (u16 raw 0 land 0x100 <> 0) acc rest
        else go (u16 raw 4 land 8 <> 0) ((raw, data) :: acc) rest
  in
  go false [] f.slots

let bytes_of f = String.concat "" (List.map snd (data_slots f))
let first_flags f = match f.slots with (raw, _) :: _ -> u16 raw 4 | [] -> 0

let gso_of f =
  match f.slots with
  | (r0, _) :: (x, _) :: _ when u16 r0 4 land 8 <> 0 && Char.code x.[0] = 1 -> u16 x 2
  | _ -> 0

(* ---- checksums, computed here ---- *)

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

let be16 s o = (Char.code s.[o] lsl 8) lor Char.code s.[o + 1]
let be32 s o = (be16 s o lsl 16) lor be16 s (o + 2)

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
let set16 b o v = Bytes.set b o (Char.chr ((v lsr 8) land 0xff)); Bytes.set b (o + 1) (Char.chr (v land 0xff))

let fix_sums b =
  let ihl = (Char.code (Bytes.get b 14) land 0xf) * 4 in
  set16 b 24 0;
  set16 b 24 (lnot (sum16 (Bytes.to_string b) 14 ihl) land 0xffff);
  let tot = be16 (Bytes.to_string b) 16 in
  let tl = tot - ihl in
  set16 b (14 + ihl + 16) 0;
  let s = Bytes.to_string b in
  set16 b (14 + ihl + 16) (lnot (sum16 ~init:(sum16 s 26 8 + 6 + tl) s (14 + ihl) tl) land 0xffff)

(* What the firewall is to make of a TCP frame from the netvm, for the
   client: as its slow path would marshal it (the fast path's promise) *)
let rewrite d =
  let b = Bytes.of_string d in
  let ihl = (Char.code d.[14] land 0xf) * 4 in
  Bytes.blit_string (Macaddr.to_octets mac_cl) 0 b 0 6;
  Bytes.blit_string (Macaddr.to_octets mac_fcb) 0 b 6 6;
  Bytes.set b 15 '\000';
  Bytes.set b 22 (Char.chr (Char.code d.[22] - 1));
  Bytes.blit_string (Ipaddr.V4.to_octets client_ip) 0 b 30 4;
  let dport = be16 d (14 + ihl + 2) in
  set16 b (14 + ihl + 2) (client_port (dport - nat_port 0));
  let t = 14 + ihl in
  Bytes.set b (t + 12) (Char.chr (Char.code d.[t + 12] land 0xf0));
  Bytes.set b (t + 13) (Char.chr (Char.code d.[t + 13] land 0x3f));
  if Char.code d.[t + 13] land 0x20 = 0 then set16 b (t + 18) 0;
  fix_sums b;
  Bytes.to_string b

(* The TCP options of frame [d]: offset, length *)
let options d =
  let ihl = (Char.code d.[14] land 0xf) * 4 in
  let thl = (Char.code d.[14 + ihl + 12] lsr 4) * 4 in
  (14 + ihl + 20, thl - 20)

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

(* The fast path leaves a segment with two SACK blocks or more to the slow
   path, which parses and marshals it with mirage-tcpip's options: the
   blocks come back in reverse order (fast_path.ml), the frame is flagged
   with nothing (a checksum it computed itself) and a GSO descriptor gets
   the link's own segment size, the netvm's not carried there. Pinned, so
   that a change shows. *)
let slow_path d = sack_blocks d <> None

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

(* ---- the domains: accounting as pipeline.exe does it ---- *)

let t_ns = Array.make 8 0L
let mw = Array.make 8 0.
let deliveries = Array.make 8 0
let reset_acct () =
  Array.fill t_ns 0 8 0L; Array.fill mw 0 8 0.; Array.fill deliveries 0 8 0;
  Array.iter St.reset St.per_dom

let timed d f =
  set_dom d;
  let w0 = Gc.minor_words () in
  let t0 = now () in
  let r = f () in
  t_ns.(d) <- Int64.add t_ns.(d) (Int64.sub (now ()) t0);
  mw.(d) <- mw.(d) +. (Gc.minor_words () -. w0);
  r

let run_until_idle () =
  let n = ref 0 in
  while not (Queue.is_empty A.runq) do
    incr n;
    if !n > 1_000_000 then failwith "runaway: the domains keep notifying each other";
    let p = Queue.pop A.runq in
    let d = Hashtbl.find Xen_os.Eventchn.owner p in
    if timed d (fun () -> A.deliver_one p) then deliveries.(d) <- deliveries.(d) + 1
  done

let failures = ref 0
let passes = ref 0
let check name ok =
  Printf.printf "%s %s\n%!" (if ok then "PASS" else "FAIL") name;
  if ok then incr passes else incr failures

(* ---- a client, played as Linux's xen-netfront reads its rings ---- *)

type peer = {
  tx : (unit, unit) Ring.Rpc.Front.t;
  rx : (unit, unit) Ring.Rpc.Front.t;
  tx_gref : int;
  rx_gref : int;
  port : int;
  rx_ref : (int * Io_page.t) option array; (* by ring index mod 256: what that request posted *)
  mutable rx_cons : int; (* responses taken *)
  mutable tx_id : int;
  mutable got : frame list; (* frames taken, newest first *)
  mutable linux_errors : string list; (* what xen-netfront would have refused *)
  mutable id_mismatches : int; (* responses whose id is not their request's index *)
}

let now_ p = match Lwt.poll p with Some x -> x | None -> failwith "blocked"

let ring_page () =
  let page = Io_page.get 1 in
  let g = now_ (Xen_os.Xen.Export.get ()) in
  Xen_os.Xen.Export.grant_access ~domid:dom_fw ~writable:true g page;
  (g, page)

let make_peer () =
  set_dom dom_cl;
  let tx_gref, tx_page = ring_page () and rx_gref, rx_page = ring_page () in
  let tx = Ring.Rpc.Front.init ~sring:(Ring.Rpc.of_buf ~buf:(Io_page.to_cstruct tx_page) ~idx_size:TX.total_size ~name:"peer TX") in
  let rx = Ring.Rpc.Front.init ~sring:(Ring.Rpc.of_buf ~buf:(Io_page.to_cstruct rx_page) ~idx_size:RX.total_size ~name:"peer RX") in
  let port = Xen_os.Eventchn.bind_unbound_port () dom_fw in
  { tx; rx; tx_gref; rx_gref; port; rx_ref = Array.make 256 None; rx_cons = 0; tx_id = 0; got = []; linux_errors = [];
    id_mismatches = 0 }

(* xennet_alloc_rx_buffers: a fresh granted page for every free slot, the
   request's id its ring index *)
let refill p =
  set_dom dom_cl;
  let posted = Array.fold_left (fun a x -> if x = None then a else a + 1) 0 p.rx_ref in
  let n = min (Ring.Rpc.Front.get_free_requests p.rx) (!arg_level - posted) in
  for _ = 1 to n do
    let idx = Ring.Rpc.Front.next_req_id p.rx in
    let id = idx land 255 in
    let page = Io_page.get 1 in
    let g = now_ (Xen_os.Xen.Export.get ()) in
    Xen_os.Xen.Export.grant_access ~domid:dom_fw ~writable:true g page;
    p.rx_ref.(id) <- Some (g, page);
    RX.Request.write { RX.Request.id; gref = Int32.of_int g } (Ring.Rpc.Front.slot p.rx idx)
  done;
  if n > 0 && Ring.Rpc.Front.push_requests_and_check_notify p.rx then Xen_os.Eventchn.notify () p.port

(* xennet_poll and xennet_get_responses: the responses pushed, as frames,
   by position *)
let take p =
  set_dom dom_cl;
  let slots = ref [] in
  Ring.Rpc.Front.ack_responses p.rx (fun s -> slots := Cstruct.to_string (Cstruct.sub s 0 8) :: !slots);
  let slots = Array.of_list (List.rev !slots) in
  let n = Array.length slots in
  let page_bytes i raw =
    let id = (p.rx_cons + i) land 255 in
    match p.rx_ref.(id) with
    | None -> failwith "a response with no request"
    | Some (g, page) ->
        p.rx_ref.(id) <- None;
        ignore (Xen_os.Xen.Export.try_end_access ~release_ref:true g);
        (match raw with
         | None -> ""
         | Some raw ->
             if u16 raw 0 <> id then p.id_mismatches <- p.id_mismatches + 1;
             let off = u16 raw 2 and st = u16 raw 6 in
             let st = if st >= 0x8000 then st - 0x10000 else st in
             if st < 0 || off + st > 4096 then begin
               p.linux_errors <- Printf.sprintf "rx->offset %d, size %d" off st :: p.linux_errors;
               ""
             end else Cstruct.to_string (Cstruct.sub (Io_page.to_cstruct page) off st))
  in
  let i = ref 0 in
  while !i < n do
    let r0 = slots.(!i) in
    let acc = ref [ (r0, page_bytes !i (Some r0)) ] in
    incr i;
    (* xennet_get_extras *)
    if u16 r0 4 land 8 <> 0 then begin
      let more = ref true in
      while !more do
        if !i >= n then (p.linux_errors <- "Missing extra info" :: p.linux_errors; more := false)
        else begin
          let x = slots.(!i) in
          let typ = Char.code x.[0] in
          if typ = 0 || typ >= 5 then p.linux_errors <- Printf.sprintf "Invalid extra type: %d" typ :: p.linux_errors;
          if typ = 1 then begin
            if u16 x 2 = 0 then p.linux_errors <- "GSO size must not be zero" :: p.linux_errors;
            if Char.code x.[4] <> 1 && Char.code x.[4] <> 2 then
              p.linux_errors <- Printf.sprintf "Bad GSO type %d" (Char.code x.[4]) :: p.linux_errors
          end;
          ignore (page_bytes !i None);
          acc := (x, "") :: !acc;
          incr i;
          more := Char.code x.[1] land 1 <> 0
        end
      done
    end;
    let data = ref 1 and last = ref r0 in
    while u16 !last 4 land 4 <> 0 do
      if !i >= n then (p.linux_errors <- "Need more slots" :: p.linux_errors; last := String.make 8 '\000')
      else begin
        let r = slots.(!i) in
        acc := (r, page_bytes !i (Some r)) :: !acc;
        incr i;
        incr data;
        last := r
      end
    done;
    (* XEN_NETIF_NR_SLOTS_MIN, one more for a short first slot *)
    let st0 = u16 r0 6 in
    let max = 18 + if st0 <= 256 then 1 else 0 in
    if !data > max then p.linux_errors <- Printf.sprintf "Too many slots (%d)" !data :: p.linux_errors;
    p.got <- { slots = List.rev !acc } :: p.got
  done;
  p.rx_cons <- p.rx_cons + n;
  (* the transmit responses *)
  Ring.Rpc.Front.ack_responses p.tx (fun _ -> ())

(* xennet_start_xmit for a frame within a page: data_validated, the
   checksum full *)
let send p frame =
  set_dom dom_cl;
  let page = Io_page.get 1 in
  let len = String.length frame in
  Cstruct.blit_from_string frame 0 (Io_page.to_cstruct page) 0 len;
  let g = now_ (Xen_os.Xen.Export.get ()) in
  Xen_os.Xen.Export.grant_access ~domid:dom_fw ~writable:false g page;
  let idx = Ring.Rpc.Front.next_req_id p.tx in
  TX.Request.write
    { TX.Request.gref = Int32.of_int g; offset = 0; flags = Flags.tx_data_validated; id = p.tx_id; size = len; extras = [] }
    (Ring.Rpc.Front.slot p.tx idx);
  p.tx_id <- (p.tx_id + 1) land 0xffff;
  if Ring.Rpc.Front.push_requests_and_check_notify p.tx then Xen_os.Eventchn.notify () p.port

(* A SYN from the client, built here *)
let syn k =
  let b = Bytes.make (14 + 20 + 20) '\000' in
  Bytes.blit_string (Macaddr.to_octets mac_fcb) 0 b 0 6;
  Bytes.blit_string (Macaddr.to_octets mac_cl) 0 b 6 6;
  set16 b 12 0x0800;
  Bytes.set b 14 '\x45';
  set16 b 16 40; set16 b 18 1; set16 b 20 0x4000; Bytes.set b 22 '\064'; Bytes.set b 23 '\006';
  Bytes.blit_string (Ipaddr.V4.to_octets client_ip) 0 b 26 4;
  Bytes.blit_string (Ipaddr.V4.to_octets server) 0 b 30 4;
  set16 b 34 (client_port k); set16 b 36 server_port;
  set16 b 38 0; set16 b 40 1000;
  Bytes.set b 46 '\x50'; Bytes.set b 47 '\x02'; set16 b 48 64240;
  fix_sums b;
  Bytes.to_string b

(* A seed after which My_nat's next port is [port] (1024 + Random.int
   64511, its pick_free_port) *)
let seed_for port =
  let rec go s = if s > 50_000_000 then failwith "no seed" else (Random.init s; if 1024 + Random.int (0xffff - 1024) = port then s else go (s + 1)) in
  go 0

let () =
  Arg.parse (Arg.align speclist) (fun a -> anon := !anon @ [ a ]) "gro_replay.exe [options] CAPTURE [CASE]";
  Logs.set_level (Some Logs.Warning);
  Logs.set_reporter (Logs.format_reporter ());
  let capture = match !anon with c :: _ -> c | [] -> failwith "no capture named" in
  let cases = read_capture capture in
  let get_ts () = Mtime_clock.elapsed_ns () in
  let poll p = match Lwt.poll p with Some x -> x | None -> failwith "blocked" in
  let gso = not !arg_clnogso in
  set_dom dom_fw;
  let fu = poll (N.test_front ~vif_id:0 ~backend_id:dom_nv ~mac:mac_fu ~mtu ~peer_accepts_gso_v4:false ()) in
  set_dom dom_nv;
  let nv = poll (N.test_back ~domid:dom_fw ~device_id:0 ~frontend_mac:mac_fu ~mac:mac_nvb ~mtu ~front:fu
                   ~peer_accepts_gso_v4:false ()) in
  let peer = make_peer () in
  set_dom dom_fw;
  let fc = poll (N.test_back_rings ~domid:dom_cl ~device_id:0 ~frontend_mac:mac_cl ~mac:mac_fcb ~mtu
                   ~tx_ring_ref:(Int32.of_int peer.tx_gref) ~rx_ring_ref:(Int32.of_int peer.rx_gref)
                   ~event_channel:(string_of_int peer.port) ~peer_accepts_gso_v4:gso ()) in
  let config = { Dao.from_cmdline = true; netvm_ip; our_ip = fw_ip; dns = ip "10.139.1.1"; dns2 = ip "10.139.1.2" } in
  let clients = poll (Client_eth.create config) in
  Nat_table.seed_hash 0x2545f491;
  let nat = My_nat.create ~max_entries:5000 in
  let eth_fu = poll (Eth.connect fu) in
  let interface = new Dispatcher.netvm_iface eth_fu fu (Lwt.return mac_nvb) ~my_ip:fw_ip ~other_ip:netvm_ip in
  let uplink = { Dispatcher.net = fu; eth = eth_fu; arp = Obj.magic (); interface;
                 fragments = Fragments.Cache.empty (256 * 1024); ip = Obj.magic (); udp = Obj.magic ();
                 vif = "device/vif/0"; backend = ""; since = 0L } in
  let router = Dispatcher.create ~config ~clients ~nat ~uplink:(Some uplink) in
  let dns_client _ = Lwt.return (Error (`Msg "no dns")) in
  let dns_responses = Lwt_mvar.create_empty () in
  ignore (Dispatcher.uplink_listen get_ts dns_responses router);
  Lwt_condition.broadcast router.Dispatcher.uplink_connected ();
  let eth_fc = poll (Eth.connect fc) in
  let iface = new Dispatcher.client_iface eth_fc fc ~domid:dom_cl ~gateway_ip:fw_ip ~client_ip mac_cl in
  let root = Dao.db_root client_ip in
  iface#set_rules (Qubes.DB.KeyMap.add (root ^ "/0000") "action=accept" Qubes.DB.KeyMap.empty);
  ignore (Client_eth.add_client clients iface);
  ignore (Dispatcher.conf_vif get_ts { Dao.ClientVif.domid = dom_cl; device_id = 0 } fc clients dns_client
            [ config.dns; config.dns2 ] ~client_ip ~iface ~router ~cleanup_tasks:(Cleanup.create ()) () ());
  (* the netvm sees the SYNs; the ports the NAT chose *)
  let seen_ports = Hashtbl.create 4 in
  set_dom dom_nv;
  ignore (N.listen_csum nv (fun frame ~csum:_ ~gso_size:_ ->
      if Cstruct.length frame >= 54 && Cstruct.get_uint8 frame 23 = 6 && Cstruct.get_uint8 frame 47 land 0x02 <> 0 then
        Hashtbl.replace seen_ports (Cstruct.BE.get_uint16 frame 34) (Cstruct.BE.get_uint16 frame 36);
      Lwt.return_unit));
  refill peer;
  run_until_idle ();
  for k = 0 to flows - 1 do
    Random.init (seed_for (nat_port k));
    send peer (syn k);
    run_until_idle ();
    take peer;
    refill peer;
    run_until_idle ()
  done;
  let ports_ok = List.for_all (fun k -> Hashtbl.find_opt seen_ports (nat_port k) = Some server_port) (List.init flows Fun.id) in
  check (Printf.sprintf "setup: the NAT gave the client's %d connections the capture's ports (%d SYNs seen)" flows
           (Hashtbl.length seen_ports)) ports_ok;
  if not ports_ok then exit 1;
  peer.got <- [];
  let pages0 = N.test_rx_pages fu in
  (* Replay [frames]: written while the uplink's posted requests take them,
     then everything runs, the client takes its frames and posts again *)
  let replay frames =
    (* one turn: everything runs, the client takes what it got and posts
       again; true if it got anything *)
    let turn () =
      run_until_idle ();
      let before = peer.rx_cons in
      take peer; refill peer; run_until_idle ();
      peer.rx_cons <> before
    in
    let rec go = function
      | [] ->
          (* until a turn brings nothing, twice *)
          let rec drain idle = if idle < 2 then drain (if turn () then 0 else idle + 1) in
          drain 0
      | f :: rest ->
          let rec put k =
            set_dom dom_nv;
            if N.test_rx_write_raw nv f.slots then ()
            else if k = 0 then failwith "the uplink posts no requests"
            else (ignore (turn ()); put (k - 1))
          in
          put 10_000;
          go rest
    in
    go frames
  in
  (* each batch's frames, then what came of them *)
  let replay_case c =
    List.map (fun b -> let n0 = List.length peer.got in replay b;
               let rec firsts k l = if k = 0 then [] else match l with x :: r -> x :: firsts (k - 1) r | [] -> [] in
               List.rev (firsts (List.length peer.got - n0) peer.got)) c.batches
  in
  let link_mss d =
    let ihl = (Char.code d.[14] land 0xf) * 4 in
    let thl = (Char.code d.[14 + ihl + 12] lsr 4) * 4 in
    mtu - ihl - thl
  in
  if !arg_bench then begin
    let name = match !anon with [ _; n ] -> n | _ -> failwith "-bench CAPTURE CASE" in
    let c = match List.find_opt (fun c -> c.name = name) cases with Some c -> c | None -> failwith ("no case " ^ name) in
    let payload f = let d = bytes_of f in let ihl = (Char.code d.[14] land 0xf) * 4 in
      be16 d 16 - ihl - ((Char.code d.[14 + ihl + 12] lsr 4) * 4) in
    let per_pass = List.fold_left (fun a f -> a + payload f) 0 (frames_of c) in
    let passes = max 1 (!arg_mb * 1048576 / per_pass) in
    for _ = 1 to max 1 (passes / 10) do ignore (replay_case c); peer.got <- [] done;
    reset_acct ();
    let g0 = Gc.quick_stat () in
    let got = ref 0 in
    for _ = 1 to passes do
      ignore (replay_case c);
      got := !got + List.length peer.got;
      peer.got <- []
    done;
    let g1 = Gc.quick_stat () in
    let mb = float (passes * per_pass) /. 1048576. in
    let fw = St.per_dom.(dom_fw) in
    let pm x = float x /. mb in
    Printf.printf
      "%s, client %s: per MB of payload: netvm frames %.0f, client frames %.0f, fw copy ops %.0f, copy hypercalls %.0f, notifies %.0f, wakes %.0f, words %.0f (promoted %.0f), ns %.0f (noisy)\n%!"
      name (if gso then "with GSO" else "without GSO")
      (pm (passes * List.length (frames_of c))) (pm !got) (pm fw.St.gnt_copy) (pm fw.St.gnt_copy_calls) (pm fw.St.notify)
      (pm deliveries.(dom_fw)) (mw.(dom_fw) /. mb)
      ((g1.Gc.promoted_words -. g0.Gc.promoted_words) /. mb)
      (Int64.to_float t_ns.(dom_fw) /. mb);
    exit 0
  end;
  let out = ref [] in
  List.iter (fun c ->
      peer.got <- [];
      let e0 = List.length peer.linux_errors in
      let out_batches = replay_case c in
      let got = List.concat out_batches in
      out := { name = c.name; batches = out_batches } :: !out;
      let c = { c with batches = [ frames_of c ] } in
      let frames_in = frames_of c in
      let ins = List.map bytes_of frames_in in
      let outs = List.map bytes_of got in
      let problems = ref [] in
      let bad fmt = Printf.ksprintf (fun m -> problems := m :: !problems) fmt in
      (* what the netvm sent: right, to begin with *)
      List.iteri (fun i d -> if not (ipv4_ok d && tcp_ok d) then bad "netvm frame %d: a wrong checksum" i) ins;
      let gso_in = List.length (List.filter (fun f -> gso_of f > 0) frames_in) in
      if gso then begin
        if List.length got <> List.length ins then bad "%d frames for %d" (List.length got) (List.length ins)
        else
          List.iteri (fun i (fi, fo) ->
              let din = bytes_of fi and dout = bytes_of fo in
              let slow = slow_path din in
              let e = if slow then reverse_sack (rewrite din) else rewrite din in
              if dout <> e then bad "frame %d: not the rewrite of the netvm's (%s)" i (first_diff dout e);
              if not (ipv4_ok dout && tcp_ok dout) then bad "frame %d: a wrong checksum" i;
              let fl = first_flags fo land 3 in
              if fl <> (if slow then 0 else 1) then bad "frame %d: checksum flags %#x" i fl;
              let g = gso_of fo and gin = gso_of fi in
              let want =
                if String.length dout <= 14 + mtu then 0
                else if gin >= 536 && gin < link_mss din && not slow then gin
                else link_mss din
              in
              if g <> want then bad "frame %d: gso_size %d where %d (the netvm's %d)" i g want gin)
            (List.combine frames_in got)
      end else begin
        (* with the flag each is to have: data_validated as the netvm said,
           where the fast path takes the frame; nothing where the slow path
           marshals it (cuts it, or leaves it its options) *)
        let want =
          List.concat_map
            (fun d ->
              let slow = slow_path d in
              let e = if slow then reverse_sack (rewrite d) else rewrite d in
              if String.length d <= 14 + mtu then [ (e, if slow then 0 else 1) ]
              else List.map (fun x -> (x, 0)) (cut ~mss:(link_mss d) e))
            ins
        in
        if List.length outs <> List.length want then bad "%d frames where %d" (List.length outs) (List.length want)
        else
          List.iteri (fun i ((w, fl), (o, fo)) ->
              if first_flags fo land 3 <> fl then bad "segment %d: checksum flags %#x, not %#x" i (first_flags fo land 3) fl;
              if o <> w then bad "segment %d: not the netvm's frame as Linux would cut it (%s)" i (first_diff o w);
              if not (ipv4_ok o && tcp_ok o) then bad "segment %d: a wrong checksum" i;
              if String.length o > 14 + mtu then bad "segment %d: %d bytes" i (String.length o))
            (List.combine want (List.combine outs got));
        List.iteri (fun i f -> if gso_of f <> 0 then bad "frame %d: a GSO descriptor for a client without GSO" i) got
      end;
      let s_in = List.map (fun (p, b, r) -> (client_port (p - nat_port 0), b, r)) (streams ins) in
      if streams outs <> s_in then bad "the connections' bytes or sequence numbers differ";
      let lin = List.length peer.linux_errors - e0 in
      if lin > 0 then bad "%d slots xen-netfront would refuse (%s)" lin (List.hd peer.linux_errors);
      if peer.id_mismatches > 0 then bad "%d response ids not their request's" peer.id_mismatches;
      let pages = N.test_rx_pages fu in
      if pages <> pages0 then bad "the uplink holds %d receive pages, not %d" pages pages0;
      let gso_out = List.length (List.filter (fun f -> gso_of f > 0) got) in
      let sizes = List.sort_uniq compare (List.filter_map (fun f -> match gso_of f with 0 -> None | g -> Some g) got) in
      check
        (Printf.sprintf "%s, client %s: %d netvm frames (%d GSO) -> %d frames (%d GSO, gso_size %s, %d slots)%s" c.name
           (if gso then "with GSO" else "without GSO") (List.length ins) gso_in (List.length got) gso_out
           (String.concat "," (List.map string_of_int sizes))
           (List.fold_left (fun a f -> a + List.length f.slots) 0 got)
           (match List.rev !problems with
            | [] -> ""
            | l -> "; problems: " ^ String.concat "; " (List.filteri (fun i _ -> i < 8) l)))
        (!problems = []))
    cases;
  if !arg_out <> "" then write_capture !arg_out (List.rev !out);
  Printf.printf "SUMMARY %d passed, %d failed\n" !passes !failures;
  exit (if !failures = 0 then 0 else 1)
