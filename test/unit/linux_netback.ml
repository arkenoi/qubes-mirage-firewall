(* A netvm's vif played as Linux's xen-netback reads a transmit ring: a
   transcription of xenvif_tx_build_gops (with xenvif_get_extras,
   xenvif_count_requests and xenvif_set_skb_gso), which takes each slot's
   bytes for what the slots before it say they are. The netvm's end of a
   frontend's rings is here too, slots and responses by hand. *)

open Wire
open Linux_netfront

type skb = {
  data : string;
  flags : int; (* the first request's: csum_blank, data_validated *)
  gso_size : int; (* 0 without a descriptor *)
  slots : (string * string) list; (* as Wire.frame's *)
}

(* What it does with the slots of a frame: hands them on, drops them, or
   disables the device, whatever may follow (xenvif_fatal_tx_err) *)
type read = Skb of skb | Dropped | Fatal of string

let reads (a : string array) =
  let n = Array.length a in
  let gref k = u16 a.(k) 0 lor (u16 a.(k) 2 lsl 16) in
  let offset k = u16 a.(k) 4 and flags k = u16 a.(k) 6 and size k = u16 a.(k) 10 in
  let page g = Option.map Io_page.to_cstruct (Xen_os.Xen.granted g) in
  let result = ref [] in
  let say r = result := r :: !result in
  let exception Disabled of string in
  let fatal why = raise (Disabled why) in
  let cons = ref 0 in
  (try
     while !cons < n do
       let first = !cons in
       incr cons;
       let gso = ref None and mcast = ref false in
       if flags first land extra_info <> 0 then begin
         let more = ref true in
         while !more do
           if !cons >= n then fatal "Missing extra info";
           let typ = Char.code a.(!cons).[0] and fl = Char.code a.(!cons).[1] in
           if typ = 0 || typ >= 6 then fatal "Invalid extra type";
           if typ = 1 then gso := Some (u16 a.(!cons) 2, Char.code a.(!cons).[4]);
           if typ = 2 || typ = 3 then mcast := true;
           incr cons;
           more := fl land 1 <> 0
         done
       end;
       let extras = List.init (!cons - first - 1) (fun k -> (a.(first + 1 + k), "")) in
       if !mcast then say Dropped
       else begin
         let slots = ref 0 and left = ref (size first) and drop = ref false in
         let more = ref (flags first land more_data <> 0) in
         while !more do
           if !slots >= n - !cons then fatal "Asked for more slots than there are";
           if !slots >= 20 then fatal "Malicious frontend using too many slots";
           if !slots >= 18 then drop := true;
           let k = !cons + !slots in
           if size k > !left then drop := true;
           left := !left - size k;
           incr slots;
           if offset k + size k > 4096 then fatal "Cross page boundary";
           more := flags k land more_data <> 0
         done;
         let rest = List.init !slots (fun i -> !cons + i) in
         cons := !cons + !slots;
         if !drop then say Dropped
         else if !left < 14 then say Dropped
         else if offset first + !left > 4096 then fatal "Cross page boundary"
         else begin
           (match !gso with
            | Some (0, _) -> fatal "GSO size must not be zero"
            | Some (_, t) when t <> 1 -> fatal "Bad GSO type" (* IPv6 is not offered *)
            | _ -> ());
           let bytes (k, len) =
             match page (gref k) with
             | Some b when len > 0 -> Some (a.(k), Cstruct.to_string b ~off:(offset k) ~len)
             | _ when len = 0 -> Some (a.(k), "")
             | _ -> None in
           match List.map bytes ((first, !left) :: List.map (fun k -> (k, size k)) rest) with
           | l when List.for_all Option.is_some l ->
             let l = List.filter_map Fun.id l in
             say (Skb { data = String.concat "" (List.map snd l);
                        flags = flags first land (csum_blank lor data_validated);
                        gso_size = (match !gso with Some (s, _) -> s | None -> 0);
                        slots = List.hd l :: extras @ List.tl l })
           | _ -> say Dropped (* a copy that fails *)
         end
       end
     done
   with Disabled why -> say (Fatal why));
  List.rev !result

(* The responses to the slots of such a push, one each: the id of a request
   with okay, or null for a descriptor (make_tx_response), whose id nobody
   writes: the bytes that stood there before *)
let answers slots =
  let rec go extra = function
    | [] -> []
    | raw :: rest ->
      if extra then (u16 raw 0, 1) :: go (Char.code raw.[1] land 1 <> 0) rest
      else (u16 raw 8, 0) :: go (u16 raw 6 land extra_info <> 0) rest in
  go false (Array.to_list slots)

(* ---- the rings: 256 slots from byte 64 of a page, of 12 bytes (transmit)
   and of 8 (receive); req_prod at 0, rsp_prod at 8 ---- *)

type t = {
  dom : int;
  ring : Cstruct.t; (* the transmit ring *)
  rx : Cstruct.t;
  port : Xen_os.Eventchn.t; (* the netvm's end of the event channel *)
  mutable taken : int; (* transmit slots *)
  mutable answered : int;
  mutable rx_sent : int;
}

(* Domain [dom]'s end of the rings of a frontend of domain [front_dom],
   which wrote these references in xenstore *)
let attach ~dom ~front_dom ((tx_ref, rx_ref), port) =
  set_dom dom;
  let page r = Io_page.to_cstruct (Option.get (Xen_os.Xen.granted (Int32.to_int r))) in
  { dom; ring = page tx_ref; rx = page rx_ref; port = Xen_os.Eventchn.bind_interdomain () front_dom (int_of_string port);
    taken = 0; answered = 0; rx_sent = 0 }

(* The slots the frontend has pushed and nobody took yet, as they stand.
   With none left, the next one is worth an event
   (RING_FINAL_CHECK_FOR_REQUESTS). *)
let take t =
  let prod = Int32.to_int (Cstruct.LE.get_uint32 t.ring 0) land 0xffff_ffff in
  let slots = Array.init (prod - t.taken) (fun k ->
      Cstruct.to_string t.ring ~off:(64 + (12 * ((t.taken + k) land 255))) ~len:12) in
  t.taken <- prod;
  Cstruct.LE.set_uint32 t.ring 4 (Int32.of_int (prod + 1));
  slots

let event t = set_dom t.dom; Xen_os.Eventchn.notify () t.port

(* The responses of a ring up to [prod] are there; an event only if the
   frontend has asked for one at any of the new ones, rsp_event at 12
   (RING_PUSH_RESPONSES_AND_CHECK_NOTIFY) *)
let push_responses t ring prod =
  let word at = Int32.to_int (Cstruct.LE.get_uint32 ring at) in
  let before = word 8 in
  Cstruct.LE.set_uint32 ring 8 (Int32.of_int prod);
  if (prod - word 12) land 0xffff_ffff < (prod - before) land 0xffff_ffff then event t

(* Responses, an id and a status each *)
let answer t l =
  List.iter (fun (id, status) ->
      let at = 64 + (12 * (t.answered land 255)) in
      Cstruct.LE.set_uint16 t.ring at id;
      Cstruct.LE.set_uint16 t.ring (at + 2) status;
      t.answered <- t.answered + 1) l;
  push_responses t t.ring t.answered

(* how many receive requests the frontend has posted that no frame has used *)
let posted t = Int32.to_int (Cstruct.LE.get_uint32 t.rx 0) - t.rx_sent

(* A frame to the frontend, into the pages it posted next, as xen-netback
   writes one (xenvif_rx_skb): 4 KB a slot, its checksum's flags on the first
   (NETRXF_data_validated, or 2 with it for a blank one), and after that slot
   the GSO descriptor, if the frame has a segment size *)
let send ?(flags = 1) ?(gso_size = 0) t frame =
  let n = String.length frame in
  let next () =
    let slot = Cstruct.sub t.rx (64 + (8 * (t.rx_sent land 255))) 8 in
    t.rx_sent <- t.rx_sent + 1;
    slot in
  let rec data at =
    let slot = next () and len = min 4096 (n - at) in
    let page = Option.get (Xen_os.Xen.granted (Int32.to_int (Cstruct.LE.get_uint32 slot 4))) in
    Cstruct.blit_from_string frame at (Io_page.to_cstruct page) 0 len;
    let first = if at > 0 then 0 else flags lor if gso_size > 0 then extra_info else 0 in
    (* the id stays: offset, flags, status *)
    Cstruct.LE.set_uint16 slot 2 0;
    Cstruct.LE.set_uint16 slot 4 (first lor if at + len < n then more_data else 0);
    Cstruct.LE.set_uint16 slot 6 len;
    if at = 0 && gso_size > 0 then begin
      let slot = next () in
      Cstruct.LE.set_uint16 slot 0 1; Cstruct.LE.set_uint16 slot 2 gso_size;
      Cstruct.LE.set_uint16 slot 4 1; Cstruct.LE.set_uint16 slot 6 0
    end;
    if at + len < n then data (at + len) in
  data 0;
  push_responses t t.rx t.rx_sent
