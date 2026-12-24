(* A client's vif played as Linux's xen-netfront uses its rings, over the
   simulated Xen: the receive ring's requests posted with the ring index as
   id and its responses taken by position, the GSO descriptor and slot
   limits as xennet_get_responses, xennet_get_extras and xennet_set_skb_gso
   check them; the transmit ring's requests as xennet_start_xmit lays them
   out, each request's grant ended when its response comes. *)

open Wire

let dom_backend = 1 (* the firewall *)
let now p = match Lwt.poll p with Some x -> x | None -> failwith "blocked"
let set_dom d = Xen_os.Stats.current := d

(* NETTXF_* *)
let csum_blank = 1 and data_validated = 2 and more_data = 4 and extra_info = 8

type t = {
  dom : int;
  mutable level : int; (* at most this many receive requests posted *)
  tx : (unit, unit) Ring.Rpc.Front.t;
  rx : (unit, unit) Ring.Rpc.Front.t;
  tx_gref : int;
  rx_gref : int;
  port : int;
  rx_ref : (int * Io_page.t) option array; (* by ring index mod 256: what that request posted *)
  mutable rx_cons : int; (* responses taken *)
  tx_ref : (int, int) Hashtbl.t; (* the requests not answered yet: id, grant *)
  mutable tx_id : int;
  mutable descriptors : int; (* extra_info slots not answered yet *)
  tx_extras : (int, int) Hashtbl.t; (* how many of them follow a request, by its id *)
  mutable nulls : int; (* answers to them that must come next *)
  mutable got : frame list; (* frames taken, newest first *)
  mutable linux_errors : string list; (* what xen-netfront would have refused *)
  mutable id_mismatches : int; (* responses whose id is not their request's index *)
  mutable tx_errors : string list; (* transmit responses other than one okay a request and behind it one null a descriptor *)
}

let ring_page () =
  let page = Io_page.get 1 in
  let g = now (Xen_os.Xen.Export.get ()) in
  Xen_os.Xen.Export.grant_access ~domid:dom_backend ~writable:true g page;
  (g, page)

let create ~dom ~level =
  set_dom dom;
  let tx_gref, tx_page = ring_page () and rx_gref, rx_page = ring_page () in
  let tx = Ring.Rpc.Front.init ~sring:(Ring.Rpc.of_buf ~buf:(Io_page.to_cstruct tx_page) ~idx_size:TX.total_size ~name:"peer TX") in
  let rx = Ring.Rpc.Front.init ~sring:(Ring.Rpc.of_buf ~buf:(Io_page.to_cstruct rx_page) ~idx_size:RX.total_size ~name:"peer RX") in
  let port = Xen_os.Eventchn.bind_unbound_port () dom_backend in
  { dom; level; tx; rx; tx_gref; rx_gref; port; rx_ref = Array.make 256 None; rx_cons = 0; tx_ref = Hashtbl.create 64;
    tx_id = 0; descriptors = 0; tx_extras = Hashtbl.create 64; nulls = 0; got = []; linux_errors = []; id_mismatches = 0; tx_errors = [] }

(* ---- the receive ring ---- *)

(* A frame's bytes, its first slot's flags and its descriptor's segment
   size (0 if none), read from its receive slots as a frontend reads them *)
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

(* xennet_alloc_rx_buffers: a fresh granted page for every free slot, the
   request's id its ring index *)
let refill p =
  set_dom p.dom;
  let posted = Array.fold_left (fun a x -> if x = None then a else a + 1) 0 p.rx_ref in
  let n = min (Ring.Rpc.Front.get_free_requests p.rx) (p.level - posted) in
  for _ = 1 to n do
    let idx = Ring.Rpc.Front.next_req_id p.rx in
    let id = idx land 255 in
    let page = Io_page.get 1 in
    let g = now (Xen_os.Xen.Export.get ()) in
    Xen_os.Xen.Export.grant_access ~domid:dom_backend ~writable:true g page;
    p.rx_ref.(id) <- Some (g, page);
    RX.Request.write { RX.Request.id; gref = Int32.of_int g } (Ring.Rpc.Front.slot p.rx idx)
  done;
  if n > 0 && Ring.Rpc.Front.push_requests_and_check_notify p.rx then Xen_os.Eventchn.notify () p.port

(* xennet_tx_buf_gc: a null is an extra_info slot's, any other answer a
   request's by its id. Only okay is right here: the test's frames are.
   The nulls come right behind the answer to the request their slots
   followed, as netback writes them: xennet_tx_buf_gc does not look, but a
   debug build of the Windows driver stops the guest at any other order
   (TransmitterRingPoll in xenvif's transmitter.c). *)
let answered p slot =
  let bad fmt = Printf.ksprintf (fun m -> p.tx_errors <- m :: p.tx_errors) fmt in
  match Cstruct.LE.get_uint16 slot 0, Cstruct.LE.get_uint16 slot 2 with
  | _, 1 ->
      if p.descriptors > 0 then p.descriptors <- p.descriptors - 1 else bad "a null for no descriptor";
      if p.nulls > 0 then p.nulls <- p.nulls - 1 else bad "a null that is not behind its request's answer"
  | id, status -> (
      if p.nulls > 0 then bad "an answer for id %d where %d nulls should be" id p.nulls;
      p.nulls <- Option.value ~default:0 (Hashtbl.find_opt p.tx_extras id);
      Hashtbl.remove p.tx_extras id;
      match Hashtbl.find_opt p.tx_ref id with
      | None -> bad "a response (%d) for id %d, which no request waits for" status id
      | Some g ->
          Hashtbl.remove p.tx_ref id;
          ignore (Xen_os.Xen.Export.try_end_access ~release_ref:true g);
          if status <> 0 then bad "request %d answered %d" id (if status >= 0x8000 then status - 0x10000 else status))

(* xennet_poll and xennet_get_responses: the responses pushed, as frames,
   by position *)
let take p =
  set_dom p.dom;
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
              p.linux_errors <- Printf.sprintf "Bad GSO type %d" (Char.code x.[4]) :: p.linux_errors;
            (* xen-netfront takes either type for any frame, but Linux then
               refuses to cut an IPv4 one marked TCPv6 (tcp4_gso_segment) *)
            let d = snd (List.hd (List.rev !acc)) in
            if String.length d >= 14 && String.sub d 12 2 = "\008\000" && Char.code x.[4] <> 1 then
              p.linux_errors <- Printf.sprintf "GSO type %d for an IPv4 frame" (Char.code x.[4]) :: p.linux_errors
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
    (* xennet_get_responses takes one more, but xennet_fill_frags drops the
       frame: MAX_SKB_FRAGS, and one more if the first slot's bytes all go
       to the skb's head (RX_COPY_THRESHOLD) *)
    let st0 = u16 r0 6 in
    let max = 17 + if st0 <= 256 then 1 else 0 in
    if !data > max then p.linux_errors <- Printf.sprintf "Too many slots (%d)" !data :: p.linux_errors;
    p.got <- { slots = List.rev !acc } :: p.got
  done;
  p.rx_cons <- p.rx_cons + n;
  (* the transmit responses *)
  Ring.Rpc.Front.ack_responses p.tx (answered p);
  (* the driver counts them anew at each look at the ring: one push has them all *)
  if p.nulls > 0 then begin
    p.tx_errors <- Printf.sprintf "%d nulls missing at the end of a push" p.nulls :: p.tx_errors;
    p.nulls <- 0
  end

(* ---- the transmit ring ---- *)

let request ~flags ~offset ~size =
  let b = Bytes.make 12 '\000' in
  Bytes.set_uint16_le b 4 offset; Bytes.set_uint16_le b 6 flags; Bytes.set_uint16_le b 10 size;
  Bytes.to_string b

let gso_descriptor gso_size =
  let b = Bytes.make 12 '\000' in
  Bytes.set_uint8 b 0 1; Bytes.set_uint16_le b 2 gso_size; Bytes.set_uint8 b 4 1;
  Bytes.to_string b

(* The slots of [data], whose bytes lie in the [areas]: the skb's linear one,
   from skb->data on, then its fragments, each an offset into its first page
   and a length. A piece ends where its page does (xennet_make_txreqs, over
   gnttab_foreach_grant_in_range). The first request says the length of the
   whole, and its descriptor follows it. *)
let lay_out ?(flags = csum_blank lor data_validated) ~gso_size areas data =
  let rec pieces (offset, len) =
    if len = 0 then [] else
      let n = min len (4096 - offset) in
      (offset, n) :: pieces (0, len - n) in
  let l = List.concat_map pieces areas in
  let last = List.length l - 1 in
  let at = ref 0 in
  let slots = List.mapi (fun k (offset, len) ->
      let d = String.sub data !at len in
      at := !at + len;
      let flags = (if k = 0 then flags lor (if gso_size > 0 then extra_info else 0) else 0) lor if k < last then more_data else 0 in
      (request ~flags ~offset ~size:(if k = 0 then String.length data else len), d)) l in
  if !at <> String.length data then invalid_arg "lay_out: the areas do not hold the frame";
  match slots with
  | first :: rest when gso_size > 0 -> { slots = first :: (gso_descriptor gso_size, "") :: rest }
  | slots -> { slots }

(* Writes a frame's slots as they are but for each request's grant, of a page
   of its own with the bytes where the slot says, and its id, one not in use
   ([keep_ids]: the recorded one). The backend is told by [push]. False if
   the ring has no room. *)
let transmit ?(keep_ids = false) p f =
  set_dom p.dom;
  if Ring.Rpc.Front.get_free_requests p.tx < List.length f.slots then false
  else begin
    let extra = ref false and last = ref 0 in
    List.iter (fun (raw, data) ->
        let slot = Ring.Rpc.Front.slot p.tx (Ring.Rpc.Front.next_req_id p.tx) in
        Cstruct.blit_from_string raw 0 slot 0 12;
        if !extra then begin
          extra := Char.code raw.[1] land 1 <> 0;
          p.descriptors <- p.descriptors + 1;
          Hashtbl.replace p.tx_extras !last (1 + Option.value ~default:0 (Hashtbl.find_opt p.tx_extras !last))
        end else begin
          extra := u16 raw 6 land extra_info <> 0;
          let page = Io_page.get 1 in
          Cstruct.blit_from_string data 0 (Io_page.to_cstruct page) (u16 raw 4) (String.length data);
          let g = now (Xen_os.Xen.Export.get ()) in
          Xen_os.Xen.Export.grant_access ~domid:dom_backend ~writable:false g page;
          let id = if keep_ids then u16 raw 8 else p.tx_id in
          p.tx_id <- (p.tx_id + 1) land 0xffff;
          if Hashtbl.mem p.tx_ref id then failwith "transmit: an id in use";
          Hashtbl.replace p.tx_ref id g;
          last := id;
          Cstruct.LE.set_uint32 slot 0 (Int32.of_int g);
          Cstruct.LE.set_uint16 slot 8 id
        end) f.slots;
    true
  end

let push p =
  set_dom p.dom;
  if Ring.Rpc.Front.push_requests_and_check_notify p.tx then Xen_os.Eventchn.notify () p.port

(* a frame within a page: data_validated, the checksum full *)
let send p frame =
  if not (transmit p (lay_out ~flags:data_validated ~gso_size:0 [ (0, String.length frame) ] frame)) then
    failwith "send: the ring is full";
  push p
