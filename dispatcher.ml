open Lwt.Infix
open Fw_utils
module Csum = Netif.Csum

exception Vif_removed = Netif.Vif_removed

let drop_standing = Netif.Totals.drop_standing

module Netif = Netif.Make (Xenstore.Make (Xen_os.Xs))
module Eth = Ethernet.Make (Netif)

let src = Logs.Src.create "dispatcher" ~doc:"Networking dispatch"

module Log = (val Logs.src_log src : Logs.LOG)

(* A failed send is logged through the interface's [failures], at most once a
   minute: a device that is closed or broken, until it is torn down, fails
   every packet sent to it. *)
let send_failed failures pp =
  limited_log failures ~now:(Mirage_mtime.elapsed_ns ()) (fun suppressed ->
      Log.err (fun f ->
          f "%t (%d more failed sends on this link since the last message)" pp
            suppressed))

(* The same for a packet that is dropped, or an address that is wrong: whoever
   sends it, a client, the LAN or the Internet, can do so all the time. [drops]
   is that of the client it came from, or could not be sent to, or
   [outside_drops]. *)
let dropped ?(level = Logs.Warning) drops kind pp =
  limited_log (of_kind drops kind) ~now:(Mirage_mtime.elapsed_ns ()) (fun suppressed ->
      Log.msg level (fun f -> f "%t (%d more since the last such message)" pp suppressed))

let outside_drops = drops ()

(* Ethernet.write refuses any size above the MTU, and an aggregated frame is
   larger than its link on purpose; nor does it take a flag for the checksum.
   For those, put the fourteen header bytes in ourselves and hand the frame to
   the device. *)
let write_frame eth netif ~failures ~where ~dst ~proto ?size ?(gso_size = 0)
    ?(csum = Csum.none) fillfn =
  match size with
  | Some size when size > Eth.mtu eth || csum <> Csum.none -> (
      let hdr =
        {
          Ethernet.Packet.source = Eth.mac eth;
          destination = dst;
          ethertype = proto;
        }
      in
      let header_size = Ethernet.Packet.sizeof_ethernet in
      Netif.write_csum netif ~csum ~gso_size ~size:(header_size + size)
        (fun frame ->
          match Ethernet.Packet.into_cstruct hdr frame with
          | Error msg ->
              send_failed failures (fun f ->
                  Fmt.pf f "%s: bad ethernet header: %s" where msg);
              0
          | Ok () -> header_size + fillfn (Cstruct.shift frame header_size))
      >|= function
      | Ok () -> ()
      | Error e ->
          send_failed failures (fun f ->
              Fmt.pf f "%s: failed to send a %d byte frame: %a" where size
                Netif.pp_error e))
  | _ -> (
      Eth.write eth dst proto ?size fillfn >|= function
      | Ok () -> ()
      | Error e ->
          send_failed failures (fun f -> Fmt.pf f "%s: @[%a@]" where Eth.pp_error e))

(* A frame with the first [len] bytes of [ip], an IPv4 packet, flagged [csum] (Netif.Csum),
   for the fast path: the ethernet header is written here, since
   Ethernet.write takes no flags. [dst] and [src] are MAC addresses as
   octets. *)
let write_ipv4_frame netif ~failures ~where ~src ~dst ~csum ~gso_size ~len ip =
  let header_size = Ethernet.Packet.sizeof_ethernet in
  Netif.write_csum netif ~csum ~gso_size ~size:(header_size + len) (fun frame ->
      Cstruct.blit_from_string dst 0 frame 0 6;
      Cstruct.blit_from_string src 0 frame 6 6;
      Cstruct.BE.set_uint16 frame 12 0x0800;
      Cstruct.blit ip 0 frame header_size len;
      header_size + len)
  >|= function
  | Ok () -> ()
  | Error e ->
      send_failed failures (fun f ->
          Fmt.pf f "%s: failed to send a %d byte frame: %a" where len Netif.pp_error e)

(* The same for an aggregated TCP packet to the netvm: a frame larger than
   the link, which goes with a descriptor and from pages of its own. *)
let write_gso_frame netif ~failures ~src ~dst ~csum ~gso_size ~len ip =
  let header = Cstruct.of_string (dst ^ src ^ "\x08\x00") in
  Netif.write_gso netif ~csum ~gso_size ~header (Cstruct.sub ip 0 len) >|= function
  | Ok () -> ()
  | Error e ->
      send_failed failures (fun f ->
          Fmt.pf f "Write to uplink: failed to send a %d byte aggregated frame: %a" len
            Netif.pp_error e)

module Arp = Arp.Make (Eth)
module I = Static_ipv4.Make (Eth) (Arp)
module U = Udp.Make (I)

class client_iface eth netif ~domid ~gateway_ip ~client_ip client_mac :
  client_link =
  let log_header = Fmt.str "dom%d:%a" domid Ipaddr.V4.pp client_ip in
  let failures = limited () and drops = drops () in
  let my_mac = Macaddr.to_octets (Eth.mac eth) in
  let client_mac_octets = Macaddr.to_octets client_mac in
  (* made once: a handler that refers to [failures] would otherwise be a
     closure allocated for every frame *)
  let uncaught ex =
    (* usually Netback_shutdown, because the client disconnected *)
    send_failed failures (fun f ->
        Fmt.pf f "uncaught exception trying to send to client: @[%s@]"
          (Printexc.to_string ex));
    Lwt.return_unit
  in
  object
    val mutable rules = []
    method get_rules = rules
    method set_rules new_db = rules <- Dao.read_rules new_db client_ip
    method my_mac = Eth.mac eth
    method max_frame_size = Netif.max_frame_size netif
    method max_gso_frame = Netif.max_gso_frame netif
    method mtu = Eth.mtu eth
    method other_mac = client_mac
    method my_ip = gateway_ip
    method other_ip = client_ip

    method writev ?size ?gso_size ?csum proto fillfn =
      Lwt.catch
        (fun () ->
          write_frame eth netif ~failures ~where:"error trying to send to client"
            ~dst:client_mac ~proto ?size ?gso_size ?csum fillfn)
        uncaught

    method log_header = log_header
    method drops = drops

    method takes_csum_blank = Netif.peer_takes_csum_blank netif
    method takes_gso_blank = Netif.peer_takes_csum_blank netif

    method write_ipv4 ~csum ~gso_size ~len ip =
      Lwt.catch
        (fun () ->
          write_ipv4_frame netif ~failures ~where:"error trying to send to client"
            ~src:my_mac ~dst:client_mac_octets ~csum ~gso_size ~len ip)
        uncaught
  end

class netvm_iface eth netif mac ~my_ip ~other_ip : interface =
  let failures = limited () in
  let my_mac = Macaddr.to_octets (Eth.mac eth) in
  let mac_octets = Lwt.map Macaddr.to_octets mac in
  let uncaught ex =
    send_failed failures (fun f ->
        Fmt.pf f "uncaught exception trying to send to uplink: @[%s@]"
          (Printexc.to_string ex));
    Lwt.return_unit
  in
  object
    method my_mac = Eth.mac eth
    method max_frame_size = Netif.max_frame_size netif
    method max_gso_frame = Netif.max_gso_frame netif
    method mtu = Eth.mtu eth
    method my_ip = my_ip
    method other_ip = other_ip

    method writev ?size ?gso_size ?csum ethertype fillfn =
      Lwt.catch
        (fun () ->
          mac >>= fun dst ->
          write_frame eth netif ~failures ~where:"Write to uplink" ~dst
            ~proto:ethertype ?size ?gso_size ?csum fillfn)
        uncaught

    method drops = outside_drops
    method takes_csum_blank = Netif.peer_takes_csum_blank netif
    method takes_gso_blank = true

    method write_ipv4 ~csum ~gso_size ~len ip =
      Lwt.catch
        (fun () ->
          match Lwt.state mac_octets with
          | _ when gso_size > 0 && len > Eth.mtu eth && Netif.max_gso_frame netif > 0 ->
              mac_octets >>= fun dst ->
              write_gso_frame netif ~failures ~src:my_mac ~dst ~csum ~gso_size ~len ip
          | Lwt.Return dst ->
              write_ipv4_frame netif ~failures ~where:"Write to uplink" ~src:my_mac ~dst
                ~csum ~gso_size ~len ip
          | _ ->
              mac_octets >>= fun dst ->
              write_ipv4_frame netif ~failures ~where:"Write to uplink" ~src:my_mac ~dst
                ~csum ~gso_size ~len ip)
        uncaught
  end

type uplink = {
  net : Netif.t;
  eth : Eth.t;
  arp : Arp.t;
  interface : interface;
  fragments : Fragment_cache.t;
  ip : I.t;
  udp : U.t;
  vif : string; (* our network device in xenstore, e.g. device/vif/0 *)
  backend : string; (* its backend's xenstore path, in the netvm *)
  since : int64; (* Mirage_mtime.elapsed_ns when it was connected *)
  let_go : unit -> unit; (* of who waits for the netvm's address to send to it *)
}

type t = {
  uplink_connected : unit Lwt_condition.t;
  uplink_disconnect : unit Lwt_condition.t;
  uplink_disconnected : unit Lwt_condition.t;
  uplink_lock : Lwt_mutex.t; (* one uplink connection or replacement at once *)
  mutable uplink_lost : bool; (* no uplink, but we are waiting for one *)
  mutable config : Dao.network_config;
  clients : Client_eth.t;
  nat : My_nat.t;
  client_gso : bool; (* clients may send aggregated frames (--client-gso) *)
  mutable uplink : uplink option;
}

let create ~client_gso ~config ~clients ~nat ~uplink =
  {
    uplink_connected = Lwt_condition.create ();
    uplink_disconnect = Lwt_condition.create ();
    uplink_disconnected = Lwt_condition.create ();
    uplink_lock = Lwt_mutex.create ();
    uplink_lost = false;
    config;
    clients;
    nat;
    client_gso;
    uplink;
  }

let update t ~config ~uplink =
  t.config <- config;
  t.uplink <- uplink;
  Lwt.return_unit

(* Where a packet from the netvm goes: to a client, or nowhere if that client
   has left. It would be of no use to the netvm, and the netvm's next frames
   would wait until it has taken this one back. *)
let target_client t dst_ip =
  match Client_eth.lookup t.clients dst_ip with
  | Some client_link -> Some (client_link :> interface)
  | None -> None

let target_ip t dst_ip =
  match target_client t dst_ip with
  | Some _ as client -> client
  | None -> (
      (* if dest is not a client, transfer it to our uplink *)
      match t.uplink with
      | None when t.uplink_lost ->
          (* our netvm is restarting or changing: dropped, once per packet
             would flood the log *)
          None
      | None -> (
          match Client_eth.lookup t.clients t.config.netvm_ip with
          | Some uplink -> Some (uplink :> interface)
          | None ->
              dropped ~level:Logs.Error outside_drops "no netvm" (fun f ->
                  Fmt.pf f
                    "We have a command line configuration %a but it's \
                     currently not connected to us (please check its netvm \
                     property)..."
                    Ipaddr.V4.pp t.config.netvm_ip);
              None)
      | Some uplink -> Some uplink.interface)

(* The log lines about a packet, by the address it says it is from *)
let drops_of t (`IPv4 (ip, _) : Nat_packet.t) =
  match Client_eth.lookup t.clients ip.Ipv4_packet.src with
  | Some client -> client#drops
  | None -> outside_drops

(* Once a client has the address, packets for it are not translated any more.
   A connection made before that, when the address was still taken for one
   outside (the client starts, or starts again), has its entry in the NAT table
   and must not keep it: its packets would arrive as ours, and the client's
   answers to us match no entry. Connections to the netvm stay as they are if it
   comes as a client: it is outside.
   What the client itself has left from before goes as well: its last vif may
   not be removed yet, or this one was closed and opened again, and nobody has
   followed its rules in between. Not before it has the address: an HVM has two
   vifs with one, and until then the connections are those of the other. *)
let add_client ?wanted t iface =
  Client_eth.add_client ?wanted t.clients iface >|= fun () ->
  let ip = iface#other_ip in
  My_nat.remove_connections t.nat ip;
  if Ipaddr.V4.compare ip t.config.netvm_ip <> 0 then
    My_nat.remove_connections_to t.nat ip

let remove_client t = Client_eth.remove_client t.clients

let classify t ip =
  if ip = Ipaddr.V4 t.config.our_ip then `Firewall
  else if ip = Ipaddr.V4 t.config.netvm_ip then `NetVM
  else (Client_eth.classify t.clients ip :> Packet.host)

let resolve t = function
  | `Firewall -> Ipaddr.V4 t.config.our_ip
  | `NetVM -> Ipaddr.V4 t.config.netvm_ip
  | #Client_eth.host as host -> Client_eth.resolve t.clients host

(* The check made before a frame is taken in, a packet forwarded, or a fragment
   kept. If memory is short, the fragments kept so far go: whoever sends them
   has to send nothing more to hold on to that memory. So does what waits for
   clients that take nothing: only a frame that needs their room would drop it,
   and none is taken in now. *)
let check_memory () =
  let v = Memory_pressure.check_packet () in
  if v = `Memory_critical then begin
    Fragment_cache.clear_all ();
    drop_standing ()
  end;
  v

(* Asked for every frame before there is a buffer for it (Netif.listen_csum).
   While memory is short none is taken in: a buffer made only to be dropped, of
   up to 64 KB, stays until a collection has freed it, and until then the next
   frames may have used up what is left. *)
let has_memory () = check_memory () = `Ok

(* Whether a packet from the netvm may say it comes from [src] *)
let is_outside t src =
  match classify t (Ipaddr.V4 src) with `External _ | `NetVM -> true | _ -> false

(* What fragments [who] sends and what becomes of them: see Fragment_cache *)
let fragment_cache who =
  let drops = limited () in
  Fragment_cache.create ~dropped:(fun why ->
      limited_log drops ~now:(Mirage_mtime.elapsed_ns ()) (fun suppressed ->
          Log.warn (fun f ->
              f "dropped an IPv4 fragment from %s: %s (%d more since the last such message)"
                who why suppressed)))

(* Transmission *)

let oversize_drops = limited ()

(* Whether [iface] is sent an aggregated TCP packet of [len] bytes with
   [gso_size] of payload to a segment as it is, when it takes one in a frame
   of up to [largest] bytes: not one its link carries anyway, which a client
   would get without its descriptor, nor one of segments so small that the
   peer would have more than some 120 to make (Netif.min_gso_size). *)
let goes_whole (iface : #interface) ~largest ~gso_size len =
  len > iface#mtu
  && len <= largest - Ethernet.Packet.sizeof_ethernet
  && gso_size >= Netif.min_gso_size

(* A packet that the link cannot carry whole. Only a TCP packet goes whole all
   the same, to a peer that takes GSO frames: the frame's descriptor tells it
   how to cut the packet. For another peer, one that the netvm aggregated is
   cut into segments the link carries (Segment.tcp), don't-fragment or not:
   in fragments one of 64 KB would be lost on a client that stores 16 of a
   packet, as MirageOS' stack does.

   There is no descriptor for a UDP or ICMP packet, and Windows' driver drops
   a frame longer than the link without one (Linux's takes it), so such a
   packet, put together from the fragments it came in
   (Nat_packet.of_ipv4_packet), leaves in fragments again. With
   don't-fragment set it is dropped, as it always was, but no longer with a
   header-only frame sent in its place (into_cstruct refused it, and the fill
   returned 0).

   [gso_size] is 0, or an aggregated packet's segment size: a client's (see
   client_handle_aggregated) or the netvm's (netvm_gso_size). Such a packet
   goes whole to a client that takes it so, and otherwise, don't-fragment or
   not, in segments of this size, or less on a narrower link: the sender's
   segments fit the whole path, larger ones may not fit a link behind the
   client. The uplink gets segments from here too, though it may take it
   whole: that is send_aggregated's to do, once the NAT table knows the
   flow. *)
let rec transmit_ipv4 ~gso_size packet (iface : #interface) =
  let (`IPv4 (ip, transport)) = packet in
  let max_payload =
    let largest = iface#max_frame_size - Ethernet.Packet.sizeof_ethernet in
    match transport with
    | `TCP _ -> largest
    | `UDP _ | `ICMP _ -> min largest iface#mtu
  in
  let too_long = Nat_packet.length packet > max_payload in
  let gso_size =
    if gso_size > 0 then
      Segment.mss ~gso_size ~mtu:iface#mtu ~headers:(Segment.header_length packet)
    else 0
  in
  if
    gso_size > 0
    && not (goes_whole iface ~largest:iface#max_frame_size ~gso_size (Nat_packet.length packet))
  then Segment.iter_s packet ~mss:gso_size (fun p -> transmit_ipv4 ~gso_size:0 p iface)
  else
    match if too_long then Segment.tcp packet ~max_len:max_payload else None with
    | Some segments -> Lwt_list.iter_s (fun p -> transmit_ipv4 ~gso_size:0 p iface) segments
    | None when too_long && ip.Ipv4_packet.off land 0x4000 <> 0 ->
        limited_log oversize_drops ~now:(Mirage_mtime.elapsed_ns ()) (fun suppressed ->
            Log.warn (fun f ->
                f "dropped a %d-byte packet with don't-fragment set for %a, whose link \
                   carries %d (%d more since the last such message)"
                  (Nat_packet.length packet) Ipaddr.V4.pp iface#other_ip max_payload
                  suppressed));
        Lwt.return_unit
    | None ->
  Lwt.catch
    (fun () ->
      let fragments = ref [] in
      (* Ask for the whole packet, capped at what may go in one frame: below
         the cap it goes over whole, above it the buffer is short and
         into_cstruct fragments (don't-fragment is handled above). *)
      let size = min (Nat_packet.length packet) max_payload in
      let fill b =
        match Nat_packet.into_cstruct packet b with
        | Error e ->
            dropped iface#drops "write" (fun f ->
                Fmt.pf f "Failed to write packet to %a: %a (%a)" Ipaddr.V4.pp
                  iface#other_ip Nat_packet.pp_error e pp_packet packet);
            0
        | Ok (n, frags) ->
            fragments := frags;
            n
      in
      (* into_cstruct has made the TCP or UDP checksum: the peer need not
         look at it. In fragments it is the whole packet's. *)
      let csum =
        match transport with
        | (`TCP _ | `UDP _) when not too_long -> Csum.validated
        | _ -> Csum.none
      in
      iface#writev ~size ~gso_size ~csum `IPv4 fill >>= fun () ->
      Lwt_list.iter_s
        (fun f ->
          let size = Cstruct.length f in
          iface#writev ~size `IPv4 (fun b ->
              Cstruct.blit f 0 b 0 size;
              size))
        !fragments)
    (fun ex ->
      dropped iface#drops "write failed" (fun f ->
          Fmt.pf f "Failed to write packet to %a: %s" Ipaddr.V4.pp iface#other_ip
            (Printexc.to_string ex));
      Lwt.return_unit)

let forward_ipv4 ?(target = target_ip) ~gso_size t packet =
  let (`IPv4 (ip, _)) = packet in
  Lwt.catch
    (fun () ->
      match target t ip.Ipv4_packet.dst with
      | Some iface -> transmit_ipv4 ~gso_size packet iface
      | None -> Lwt.return_unit)
    (fun ex ->
      let dst_ip = ip.Ipv4_packet.dst in
      dropped outside_drops "target" (fun f ->
          Fmt.pf f "Failed to lookup for target %a: %s" Ipaddr.V4.pp dst_ip
            (Printexc.to_string ex));
      Lwt.return_unit)

(* NAT *)

let translate t ~from packet = My_nat.translate t.nat ~from packet

(* Add a NAT rule for the endpoints in this frame, via a random port on the firewall. *)
let add_nat_and_forward_ipv4 ~gso_size t packet =
  let xl_host = t.config.our_ip in
  match My_nat.add_nat_rule_and_translate t.nat ~xl_host `NAT packet with
  | Ok packet -> forward_ipv4 ~gso_size t packet
  | Error e ->
      dropped (drops_of t packet) e (fun f ->
          Fmt.pf f "Failed to add NAT rewrite rule: %s (%a)" e pp_packet packet);
      Lwt.return_unit

(* Add a NAT rule to redirect this conversation to [host:port] instead of us. *)
let nat_to ~gso_size t ~host ~port packet =
  match resolve t host with
  | Ipaddr.V6 _ ->
      dropped (drops_of t packet) "IPv6" (fun f -> Fmt.string f "Cannot NAT with IPv6");
      Lwt.return_unit
  | Ipaddr.V4 target -> (
      let xl_host = t.config.our_ip in
      match
        My_nat.add_nat_rule_and_translate t.nat ~xl_host
          (`Redirect (target, port))
          packet
      with
      | Ok packet -> forward_ipv4 ~gso_size t packet
      | Error e ->
          dropped (drops_of t packet) e (fun f ->
              Fmt.pf f "Failed to add NAT redirect rule: %s (%a)" e pp_packet
                packet);
          Lwt.return_unit)

let apply_rules ~gso_size t (rules : ('a, 'b) Packet.t -> Packet.action Lwt.t) ~dst
    (annotated_packet : ('a, 'b) Packet.t) : unit Lwt.t =
  let packet = Packet.to_mirage_nat_packet annotated_packet in
  rules annotated_packet >>= fun action ->
  match (action, dst) with
  | `Accept, `Client client_link -> transmit_ipv4 ~gso_size packet client_link
  | `Accept, (`External _ | `NetVM) -> (
      match t.uplink with
      | Some uplink -> transmit_ipv4 ~gso_size packet uplink.interface
      | None -> (
          match Client_eth.lookup t.clients t.config.netvm_ip with
          | Some iface -> transmit_ipv4 ~gso_size packet iface
          | None ->
              dropped (drops_of t packet) "no output" (fun f ->
                  Fmt.pf f "No output interface for %a : drop" pp_packet packet);
              Lwt.return_unit))
  | `Accept, `Firewall ->
      dropped (drops_of t packet) "bad rule" (fun f ->
          Fmt.pf f "Bad rule: firewall can't accept packets %a" pp_packet packet);
      Lwt.return_unit
  | `NAT, _ ->
      Log.debug (fun f -> f "adding NAT rule for %a" Nat_packet.pp packet);
      add_nat_and_forward_ipv4 ~gso_size t packet
  | `NAT_to (host, port), _ -> nat_to ~gso_size t packet ~host ~port
  | `Drop reason, _ ->
      Log.debug (fun f ->
          f "Dropped packet (%s) %a" (Lazy.force reason) Nat_packet.pp packet);
      Lwt.return_unit

(* An established flow's aggregated packet from a client, a [candidate] with
   a blank checksum: its header rewritten once, then whole to a peer that
   takes it so, else in segments made where they lie. *)
let send_aggregated (iface : interface) (c : Fast_path.candidate) ip ~gso_size ~src ~dst
    ~src_port ~dst_port =
  let len = c.len in
  let gso_size = Segment.mss ~gso_size ~mtu:iface#mtu ~headers:(Segment.headers ip) in
  let rewrite ~blank_ok =
    Fast_path.rewrite ip ~len ~src ~dst ~src_port ~dst_port ~csum:Csum.blank ~blank_ok
  in
  if goes_whole iface ~largest:iface#max_gso_frame ~gso_size len then
    let csum = rewrite ~blank_ok:iface#takes_gso_blank in
    iface#write_ipv4 ~csum ~gso_size ~len ip
  else begin
    let blank = rewrite ~blank_ok:true in
    (* one that is made here is right *)
    let csum = if iface#takes_csum_blank then blank else Csum.validated in
    Segment.in_place ip ~len ~mss:gso_size (fun segment ~len ->
        if csum <> blank then Fast_path.complete (Cstruct.shift segment 20) ~len:(len - 20);
        iface#write_ipv4 ~csum ~gso_size:0 ~len segment)
  end

(* The segment size of a frame from the netvm as it is used here: what its
   descriptor says, but at least Netif.min_gso_size, so that a frame makes no
   more than some 120 segments; 0 if it has none. *)
let netvm_gso_size gso_size = if gso_size > 0 then max Netif.min_gso_size gso_size else 0

(* An established TCP flow's segment, rewritten in place by Fast_path and
   sent as the slow path would have sent it, after the same checks in the
   same order: the source (a client's own address, or an outside one from
   the netvm), the NAT lookup, the target. Whether there is memory for it was
   asked before the frame was taken in (has_memory). [None]: the slow path
   takes it. [ip] is the IPv4 packet, a view of a frame the caller owns. *)
let fast_tcp t ~from_client ~csum ~gso_size ip =
  match Fast_path.candidate ip with
  | None -> None
  | Some c -> (
      let source_ok =
        match from_client with
        | Some (iface : client_link) -> Ipaddr.V4.compare c.src iface#other_ip = 0
        | None -> (
            match classify t (Ipaddr.V4 c.src) with
            | `External _ | `NetVM -> true
            | _ -> false)
      in
      if not source_ok then None
      else
        let from = if Option.is_none from_client then My_nat.Uplink else Client in
        match My_nat.lookup_tcp t.nat ~from (c.src, c.dst, (c.src_port, c.dst_port)) with
        | None -> None
        | Some (src, dst, (src_port, dst_port)) -> (
            let target =
              if Option.is_none from_client then target_client else target_ip in
            match target t dst with
            | None -> Some Lwt.return_unit
            | Some iface when gso_size > 0 && t.client_gso && Option.is_some from_client ->
                Some (send_aggregated iface c ip ~gso_size ~src ~dst ~src_port ~dst_port)
            | Some iface
              when iface#max_frame_size - Ethernet.Packet.sizeof_ethernet < c.len
                   || (gso_size > 0 && c.len <= iface#mtu
                      && c.len - Segment.headers ip > gso_size) ->
                (* too big for the link, or several segments in a packet
                   the link carries, for which a client gets no
                   descriptor: the slow path cuts or drops it *)
                None
            | Some iface ->
                let len = c.len in
                let csum =
                  Fast_path.rewrite ip ~len ~src ~dst ~src_port ~dst_port ~csum
                    ~blank_ok:iface#takes_csum_blank
                in
                (* write_ipv4 catches what it raises *)
                Some (iface#write_ipv4 ~csum ~gso_size ~len ip)))

let ipv4_from_netvm ~gso_size t packet =
  match check_memory () with
  | `Memory_critical -> Lwt.return_unit
  | `Ok -> (
      let (`IPv4 (ip, _transport)) = packet in
      let src = classify t (Ipaddr.V4 ip.Ipv4_packet.src) in
      let dst = classify t (Ipaddr.V4 ip.Ipv4_packet.dst) in
      match Packet.of_mirage_nat_packet ~src ~dst packet with
      | None -> Lwt.return_unit
      | Some _ -> (
          match src with
          | `Client _ | `Firewall ->
              dropped outside_drops "internal source" (fun f ->
                  Fmt.pf f "Frame from NetVM has internal source IP address! %a"
                    pp_packet packet);
              Lwt.return_unit
          | (`External _ | `NetVM) as src -> (
              match translate t ~from:Uplink packet with
              | Ok frame -> forward_ipv4 ~target:target_client ~gso_size t frame
              | Error `TTL_exceeded -> Lwt.return_unit
              | Error `Untranslated -> (
                  match Packet.of_mirage_nat_packet ~src ~dst packet with
                  | None -> Lwt.return_unit
                  | Some packet -> apply_rules ~gso_size t Rules.from_netvm ~dst packet)))
      )

let icmp_error_drops = limited ()

(* A client's ICMP error is translated by the packet it quotes, and passes
   without the rules being asked, as an answer does. The client writes that
   packet itself, so it is believed only about one that was sent to the
   client, and only to whom sent it: any other could name a connection of
   another client's. The error leaves with our address, like all that is
   translated. [None]: the packet is none, or one for another client, about
   whose packets the NAT table knows nothing; or the netvm's, connected to us
   as a client is. One for such a netvm is for the outside. *)
let icmp_error_from_client ~gso_size t packet =
  match packet with
  | `IPv4 (ip, `ICMP (icmp, quoted))
    when Nat_packet.icmp_type icmp = `Error
         && Ipaddr.V4.compare ip.Ipv4_packet.src t.config.netvm_ip <> 0 -> (
      let was_sent_to_it =
        match Ipv4_packet.Unmarshal.header_of_cstruct quoted with
        | Ok (q, _) -> Ipaddr.V4.compare q.dst ip.src = 0 && Ipaddr.V4.compare q.src ip.dst = 0
        | Error _ -> false
      in
      match if was_sent_to_it then translate t ~from:Client packet else Error `Untranslated with
      | Ok (`IPv4 (ip, transport)) ->
          Some (forward_ipv4 ~gso_size t (`IPv4 ({ ip with src = t.config.our_ip }, transport)))
      | Error _ when was_sent_to_it && Option.is_some (target_client t ip.dst)
                     && Ipaddr.V4.compare ip.dst t.config.netvm_ip <> 0 -> None
      | Error _ ->
          limited_log icmp_error_drops ~now:(Mirage_mtime.elapsed_ns ()) (fun suppressed ->
              Log.warn (fun f ->
                  f "dropped an ICMP error from %a, not about a connection of its own \
                     (%d more since the last such message)"
                    Ipaddr.V4.pp ip.src suppressed));
          Some Lwt.return_unit)
  | _ -> None

(* What the client's rules say about its packet. A rule with a dsthost waits
   for our resolver, which can take seconds, and the packet is dropped if things
   have changed by then. If the client has got other rules or has left, its
   connections have been removed, and one opened now would go on without the
   new rules being asked. If a client with the address it sends to has come or
   gone, it needs an entry in the NAT table where it needed none, or the other
   way round. The sender's next packet is judged afresh. *)
let rules_of_client resolver dns_servers t packet =
  let (`Client (client : client_link)) = packet.Packet.src in
  let { Ipv4_packet.src; dst; _ } = packet.ipv4_header in
  let lookup = Client_eth.lookup t.clients in
  let rules = client#get_rules and sender = lookup src and receiver = lookup dst in
  Rules.from_client resolver dns_servers packet >|= fun action ->
  if
    client#get_rules == rules
    && Option.equal ( == ) (lookup src) sender
    && Option.equal ( == ) (lookup dst) receiver
  then action
  else `Drop (lazy "the rules or the clients changed while it waited for DNS")

let ipv4_from_client ~gso_size resolver dns_servers t ~src packet =
  match check_memory () with
  | `Memory_critical -> Lwt.return_unit
  | `Ok -> (
      match icmp_error_from_client ~gso_size t packet with
      | Some sent -> sent
      | None ->
      (* Check for existing NAT entry for this packet *)
      match translate t ~from:Client packet with
      | Ok frame ->
          forward_ipv4 ~gso_size t frame (* Some existing connection or redirect *)
      | Error `TTL_exceeded -> Lwt.return_unit
      | Error `Untranslated -> (
          (* No existing NAT entry. Check the firewall rules. *)
          let (`IPv4 (ip, _transport)) = packet in
          match classify t (Ipaddr.V4 ip.Ipv4_packet.src) with
          | `Client _ | `Firewall -> (
              let dst = classify t (Ipaddr.V4 ip.Ipv4_packet.dst) in
              match
                Packet.of_mirage_nat_packet ~src:(`Client src) ~dst packet
              with
              | None -> Lwt.return_unit
              | Some firewall_packet ->
                  apply_rules ~gso_size t
                    (rules_of_client resolver dns_servers t)
                    ~dst firewall_packet)
          | `NetVM -> ipv4_from_netvm ~gso_size t packet
          | `External _ ->
              dropped (drops_of t packet) "external source" (fun f ->
                  Fmt.pf f "Frame from Inside has external source IP address! %a"
                    pp_packet packet);
              Lwt.return_unit))

(** Handle an ARP message from the client. *)
let client_handle_arp ~fixed_arp ~(iface : #client_link) request =
  match Arp_packet.decode request with
  | Error e ->
      dropped iface#drops "ARP" (fun f ->
          Fmt.pf f "Ignored unknown ARP message from %a: %a" Ipaddr.V4.pp
            iface#other_ip Arp_packet.pp_error e);
      Lwt.return_unit
  | Ok arp -> (
      match Client_eth.ARP.input fixed_arp arp with
      | None -> Lwt.return_unit
      | Some response ->
          Lwt.catch
            (fun () ->
              iface#writev `ARP (fun b ->
                  Arp_packet.encode_into response b;
                  Arp_packet.size))
            (fun ex ->
              dropped iface#drops "ARP reply" (fun f ->
                  Fmt.pf f "Failed to write ARP to %a: %s" Ipaddr.V4.pp iface#other_ip
                    (Printexc.to_string ex));
              Lwt.return_unit))

(** Handle an IPv4 packet from the client, an aggregated one if [gso_size] is
    not 0. *)
let client_handle_ipv4 get_ts cache ~gso_size ~iface ~router dns_client dns_servers packet
    =
  let from_client src = src = iface#other_ip
  (* This can occurs when used with *BSD as netvm (and a gateway is set) *)
  and from_netvm = iface#other_ip = router.config.netvm_ip in
  let incorrect_source src =
    dropped iface#drops "source" (fun f ->
        Fmt.pf f "Incorrect source IP %a in IP packet from %a (dropping)"
          Ipaddr.V4.pp src Ipaddr.V4.pp iface#other_ip)
  in
  let accept src =
    if from_client src || (from_netvm && is_outside router src) then check_memory () = `Ok
    else (incorrect_source src; false)
  in
  match Fragment_cache.input cache ~now:(get_ts ()) ~accept packet with
  | Error e ->
      dropped iface#drops "unreadable" (fun f ->
          Fmt.pf f "Ignored unknown IPv4 message from %a: %a" Ipaddr.V4.pp
            iface#other_ip pp_unreadable (e, packet));
      Lwt.return_unit
  | Ok None -> Lwt.return_unit
  | Ok (Some packet) ->
      let (`IPv4 (ip, _)) = packet in
      let src = ip.Ipv4_packet.src in
      if from_client src then
        ipv4_from_client ~gso_size dns_client dns_servers router ~src:iface packet
      else if from_netvm then ipv4_from_netvm ~gso_size router packet
      else (
        incorrect_source src;
        Lwt.return_unit)

let aggregate_drops = limited ()

(** Handle an aggregated TCP frame from the client (--client-gso): one packet of
    up to 64 KB with the size of the segments, [gso_size] bytes of payload each,
    it stands for. Forwarded as those segments would be, by one decision for
    all of them, and still in one piece if the peer it goes to takes it so. *)
let client_handle_aggregated get_ts cache ~from_client ~iface ~router dns_client dns_servers
    frame ~csum ~gso_size =
  match Segment.aggregated frame ~blank:(csum = Csum.blank) ~gso_size with
  | Error why ->
      limited_log aggregate_drops ~now:(Mirage_mtime.elapsed_ns ()) (fun suppressed ->
          Log.warn (fun f ->
              f "dropped an aggregated frame from %a: %s (%d more since the last such message)"
                Ipaddr.V4.pp iface#other_ip why suppressed));
      Lwt.return_unit
  | Ok ip -> (
      match fast_tcp router ~from_client ~csum:Csum.blank ~gso_size ip with
      | Some sent -> sent
      | None ->
          client_handle_ipv4 get_ts cache ~gso_size ~iface ~router dns_client dns_servers ip)

(** Connect to a new client's interface and listen for incoming frames and
    firewall rule changes. *)
let conf_vif get_ts vif backend client_eth dns_client dns_servers ~client_ip
    ~iface ~router ~cleanup_tasks qubesDB () =
  let { Dao.ClientVif.domid; device_id } = vif in
  Log.info (fun f ->
      f "Client %d:%d (IP: %s) ready" domid device_id
        (Ipaddr.V4.to_string client_ip));

  (* update the rules whenever QubesDB notices a change for this IP *)
  let qubesdb_updater =
    Lwt.catch
      (fun () ->
        (* [current_rules] is None until it has read some. No connection of
           this vif was opened until then, and [add_client] has removed what was there
           before, or will: the other vif with this address may be in use. *)
        let rec update current_db current_rules =
          Qubes.DB.got_new_commit qubesDB (Dao.db_root client_ip) current_db
          >>= fun new_db ->
          iface#set_rules new_db;
          let new_rules = iface#get_rules in
          if current_rules = Some new_rules then
            Log.info (fun m ->
                m "Rules did not change for %s" (Ipaddr.V4.to_string client_ip))
          else (
            Log.info (fun m ->
                m "New firewall rules for %s@.%a"
                  (Ipaddr.V4.to_string client_ip)
                  Fmt.(list ~sep:(any "@.") Pf_qubes.Parse_qubes.pp_rule)
                  new_rules);
            (* empty NAT table if rules are updated: they might deny old connections *)
            if Option.is_some current_rules then
              My_nat.remove_connections router.nat client_ip);
          update new_db (Some new_rules)
        in
        update Qubes.DB.KeyMap.empty None)
      (function Lwt.Canceled -> Lwt.return_unit | e -> Lwt.fail e)
  in
  Cleanup.on_cleanup cleanup_tasks (fun () ->
      Lwt.cancel qubesdb_updater;
      (* nobody follows this vif's rules any more: a packet of it that still
         waits for a name must not go out by those of now *)
      iface#set_rules Qubes.DB.KeyMap.empty);

  let fixed_arp = Client_eth.ARP.create ~net:client_eth iface in
  let fragment_cache = fragment_cache (Ipaddr.V4.to_string client_ip) in
  Cleanup.on_cleanup cleanup_tasks (fun () -> Fragment_cache.clear fragment_cache);
  let listener =
    Lwt.catch
      (fun () ->
        let from_client = Some (iface :> client_link) in
        Netif.listen_csum ~accept:has_memory backend
          (fun frame ~csum ~gso_size ->
            match
              if gso_size > 0 && router.client_gso then
                Some
                  (client_handle_aggregated get_ts fragment_cache ~from_client ~iface ~router
                     dns_client dns_servers frame ~csum ~gso_size)
              else if Cstruct.length frame >= 54 && Cstruct.BE.get_uint16 frame 12 = 0x0800
              then fast_tcp router ~from_client ~csum ~gso_size (Cstruct.shift frame 14)
              else None
            with
            | Some sent -> sent
            | None ->
            match Ethernet.Packet.of_cstruct frame with
            | Error err ->
                dropped iface#drops "ethernet" (fun f ->
                    Fmt.pf f "Invalid Ethernet frame from %a: %s" Ipaddr.V4.pp
                      client_ip err);
                Lwt.return_unit
            | Ok (eth, payload) -> (
                match eth.Ethernet.Packet.ethertype with
                | `ARP -> client_handle_arp ~fixed_arp ~iface payload
                | `IPv4 ->
                    client_handle_ipv4 get_ts fragment_cache ~gso_size:0 ~iface ~router
                      dns_client dns_servers payload
                | `IPv6 -> Lwt.return_unit (* TODO: oh no! *)))
        >|= or_raise "Listen on client interface" Netif.pp_error)
      (function Lwt.Canceled -> Lwt.return_unit | e -> Lwt.fail e)
  in
  Cleanup.on_cleanup cleanup_tasks (fun () -> Lwt.cancel listener);
  (* NOTE(dinosaure): [qubes_updater] and [listener] can be forgotten, our [cleanup_task]
       will cancel them if the client is disconnected. *)
  (* Caught here, so that the log names the client: the listener re-raises
     anything that is not Lwt.Canceled, and a close makes that routine. *)
  Lwt.async (fun () ->
      Lwt.catch
        (fun () -> Lwt.pick [ qubesdb_updater; listener ])
        (function
          | Lwt.Canceled -> Lwt.return_unit
          | ex ->
            Log.warn (fun f ->
                f "client %a: listener stopped: %s" Dao.ClientVif.pp vif
                  (Printexc.to_string ex));
            Lwt.return_unit));
  Lwt.return_unit

(* What passes between two connections of a client. A guest closes its device
   when its driver is loaded again, and Windows' once or twice before it
   connects: such a client is served again at once. One that is back within a
   minute of connecting, for the sixth time in a row, or that no connection
   can be made with, waits [first_pause], and twice as long each time, up to
   [longest_pause]: each round costs us two mapped rings, an event channel and
   a dozen requests to xenstored, and the client nothing. *)
let closes_at_once = 5
let first_pause = Duration.of_sec 1
let longest_pause = Duration.of_sec 60
let lasted = Duration.of_sec 60

(** A new client VM has been found in XenStore. Find its interface and connect
    to it, one connection after another until the vif goes: until
    [cleanup_tasks] run, or until its removal, which the toolstack has asked
    for, is done. True if the toolstack has made another in its place by then.
    Does not fail: a vif that nobody serves any more has no network until its
    qube is started again. *)
let add_client get_ts dns_client dns_servers ~router vif client_ip qubesDB
    ~cleanup_tasks =
  let open Lwt.Syntax in
  let { Dao.ClientVif.domid; device_id } = vif in
  (* Lwt.wait, not Lwt.task: Lwt.pick must not cancel it *)
  let gone, has_gone = Lwt.wait () in
  let is_gone () = not (Lwt.is_sleeping gone) in
  (* A connection and a vif have different lifetimes: the vif lives until detach,
     a connection over it can close and reopen many times. Per-connection state
     lives in [conn_tasks], released as soon as its rings are gone, so the IP
     frees even if the client does not finish the close; [cleanup_tasks] keeps
     the vif's real lifetime and stops the loop. *)
  let current = ref (Cleanup.create ()) in
  Cleanup.on_cleanup cleanup_tasks (fun () ->
      if not (is_gone ()) then Lwt.wakeup_later has_gone ();
      Cleanup.cleanup !current);
  (* While the vif has no connection: finishes the toolstack's removal of it if
     that is under way, and goes on otherwise. Only the toolstack writes the
     backend's online key, and it sets it to 0 before it asks the frontend to
     close, so a guest's own cycles are still served again. libxl waits for the
     driver domain to remove the backend directory, as xl devd does for a Linux
     backend, and fails the removal after 10 s otherwise. Served again, the vif
     kept its directory and the guest was left without network. *)
  let unless_removed go_on =
    let* detaching =
      if is_gone () then Lwt.return_false else Dao.vif_detaching vif
    in
    if is_gone () then Lwt.return_false
    else if not detaching then go_on ()
    else begin
      Log.info (fun f ->
          f "client %a: the toolstack is removing its vif; not serving it again"
            Dao.ClientVif.pp vif);
      Dao.finish_vif_removal ~gone:is_gone vif
    end
  in
  (* Offers the vif to its client, and serves the connection made over it until
     that is closed. Gives how long it has been there; fails if there was none. *)
  let connection () =
    let* vtype = Dao.vif_type vif in
    Log.info (fun f ->
        f "add client vif %a type=%s with IP %a" Dao.ClientVif.pp vif vtype
          Ipaddr.V4.pp client_ip);
    let conn_tasks = Cleanup.create () in
    current := conn_tasks;
    let closed, notify = Lwt.wait () in
    let down = ref false in
    Lwt.finalize
      (fun () ->
        (* It waits for the client here, a minute if that broke its ring and
           for ever if its device stays closed, and fails when the vif is taken
           away meanwhile. *)
        let* backend =
          Netif.make_backend ~accept_gso:router.client_gso
            ~on_down:(fun () ->
                down := true;
                Cleanup.cleanup conn_tasks)
            ~on_closed:(fun () ->
                if Lwt.is_sleeping closed then Lwt.wakeup_later notify ();
                Lwt.return_unit)
            ~domid ~device_id ()
        in
        let since = Mirage_mtime.elapsed_ns () in
        let* eth = Eth.connect backend in
        (* Closed already: nothing would clean up what is set up from here on
           until the client has finished the close. Nothing waits below. *)
        let* () = if !down then closed else Lwt.return_unit in
        if !down then Lwt.return (Int64.sub (Mirage_mtime.elapsed_ns ()) since) else
        let client_mac = Netif.frontend_mac backend in
        let client_eth = router.clients in
        let gateway_ip = Client_eth.client_gw client_eth in
        let iface =
          new client_iface eth backend ~domid ~gateway_ip ~client_ip client_mac
        in
        Cleanup.on_cleanup conn_tasks (fun () -> remove_client router iface);
        (* Admission parks while another client holds this IP, so it must be
           cancellable: a stale waiter would otherwise register a dead interface
           once the IP frees. Handlers run last-registered-first, so this cancel
           precedes remove_client. If the IP has just been freed, in the same
           turn, the waiter is awake already and a cancel does nothing any
           more: then it sees that it has [ended]. *)
        let ended = ref false in
        let admission =
          Lwt.catch
            (fun () -> add_client ~wanted:(fun () -> not !ended) router iface)
            (function
              | Lwt.Canceled -> Lwt.return_unit
              | ex ->
                Log.warn (fun f ->
                    f "Error with client %a: %s" Dao.ClientVif.pp vif
                      (Printexc.to_string ex));
                Lwt.return_unit)
        in
        Cleanup.on_cleanup conn_tasks (fun () -> ended := true; Lwt.cancel admission);
        Lwt.async (fun () -> admission);
        let* () =
          Lwt.catch
            (conf_vif get_ts vif backend client_eth dns_client dns_servers
               ~client_ip ~iface ~router ~cleanup_tasks:conn_tasks qubesDB)
            (fun exn ->
              Log.warn (fun f ->
                  f "Error with client %a: %s" Dao.ClientVif.pp vif
                    (Printexc.to_string exn));
              Lwt.return_unit)
        in
        let* () = closed in
        Lwt.return (Int64.sub (Mirage_mtime.elapsed_ns ()) since))
      (fun () ->
        Cleanup.cleanup conn_tasks;
        Lwt.return_unit)
  in
  (* A close is either the guest cycling its device (a Windows driver restart,
     PnP start) or the toolstack removing it (a netvm change, a detach, a
     shutdown). A failure is one of the client's (it has reset in the middle of
     the handshake and left a revoked grant, a stale event-channel port or
     half-torn-down ring keys, or it has taken its own keys away) or one of
     xenstore's. None of them ends the service: wait_clients adds a vif only if
     its directory has not been there before. *)
  let rec serve ~closes ~pause =
    unless_removed @@ fun () ->
    let* ended =
      Lwt.catch
        (fun () -> connection () >|= fun time -> Ok time)
        (fun ex -> Lwt.return (Error ex))
    in
    unless_removed @@ fun () ->
    let closes, pause =
      match ended with
      | Ok time when time >= lasted -> (0, first_pause)
      | _ -> (closes, pause)
    in
    match ended with
    | Ok _ when closes < closes_at_once ->
        Log.info (fun f ->
            f "client %a closed its connection; serving the vif again"
              Dao.ClientVif.pp vif);
        let* () = Mirage_sleep.ns (Duration.of_ms 100) in
        serve ~closes:(closes + 1) ~pause
    | _ ->
        (match ended with
         | Ok _ ->
             Log.info (fun f ->
                 f "client %a closed its connection soon, again; serving the vif again in %a"
                   Dao.ClientVif.pp vif Duration.pp pause)
         | Error Vif_removed ->
             Log.info (fun f ->
                 f "client %a: its device has gone and its vif has not; serving that again in %a"
                   Dao.ClientVif.pp vif Duration.pp pause)
         | Error ex ->
             Log.warn (fun f ->
                 f "client %a: no connection (%s); serving the vif again in %a"
                   Dao.ClientVif.pp vif (Printexc.to_string ex) Duration.pp pause));
        (* The toolstack's removal does not wait for the end of a pause *)
        let* () =
          Lwt.pick [ Mirage_sleep.ns pause; gone; Dao.wait_vif_removed vif ]
        in
        serve ~closes ~pause:(min longest_pause (Int64.mul 2L pause))
  in
  Lwt.catch
    (fun () -> serve ~closes:0 ~pause:first_pause)
    (fun ex ->
      Log.err (fun f ->
          f "client %a: its vif is no longer served: %s" Dao.ClientVif.pp vif
            (Printexc.to_string ex));
      Lwt.return_false)

(** Watch XenStore for notifications of new clients. *)
let wait_clients get_ts dns_client dns_servers qubesDB router =
  let clients : (Cleanup.t * Ipaddr.V4.t) Dao.VifMap.t ref = ref Dao.VifMap.empty in
  let last_set = ref Dao.VifMap.empty in
  let forget key (cleanup_tasks, ip) =
    clients := Dao.VifMap.remove key !clients;
    Log.info (fun f -> f "client %a has gone" Dao.ClientVif.pp key);
    Cleanup.cleanup cleanup_tasks;
    (* Its connections go too, or the next client with its address gets their
       answers. Not if another vif with that address is there: an HVM has
       two, and a qube's next one can come before its last is gone. That
       one's connections stay; those it found, add_client has removed. *)
    if not
        (Dao.VifMap.exists
           (fun other ip' -> other <> key && Ipaddr.V4.compare ip ip' = 0)
           !last_set)
    then My_nat.remove_connections router.nat ip
  in
  let rec serve key ip =
    let cleanup_tasks = Cleanup.create () in
    let client = (cleanup_tasks, ip) in
    clients := Dao.VifMap.add key client !clients;
    Log.debug (fun f -> f "client %a arrived" Dao.ClientVif.pp key);
    Lwt.async (fun () ->
        add_client get_ts dns_client dns_servers ~router key ip qubesDB
          ~cleanup_tasks
        >|= fun made_again ->
        (* It has ended by itself: what comes there next is new. The toolstack
           can make the vif again before we have seen that it was gone; no
           change of the set tells us of it then. *)
        match Dao.VifMap.find key !clients with
        | Some current when current == client ->
            forget key client;
            if made_again then
              Option.iter (serve key) (Dao.VifMap.find key !last_set)
        | _ -> ())
  in
  Dao.watch_clients @@ fun new_set ->
  last_set := new_set;
  Dao.VifMap.iter
    (fun key client -> if not (Dao.VifMap.mem key new_set) then forget key client)
    !clients;
  Dao.VifMap.iter
    (fun key ip -> if not (Dao.VifMap.mem key !clients) then serve key ip)
    new_set;
  Lwt.return_unit

let send_dns_client_query t ~src_port ~dst ~dst_port buf =
  match t.uplink with
  | None ->
      (* expected while our netvm restarts or changes *)
      if not t.uplink_lost then
        dropped ~level:Logs.Error outside_drops "no uplink" (fun f -> Fmt.string f "No uplink interface");
      Lwt.return (Error (`Msg "failure"))
  | Some uplink ->
      Lwt.catch
        (fun () ->
          U.write ~src_port ~dst ~dst_port uplink.udp (Cstruct.of_string buf)
          >|= function
          | Error s ->
              dropped ~level:Logs.Error outside_drops "DNS" (fun f ->
                  Fmt.pf f "error sending udp packet: %a" U.pp_error s);
              Error (`Msg "failure")
          | Ok () -> Ok ())
        (fun ex ->
          dropped ~level:Logs.Error outside_drops "DNS failed" (fun f ->
              Fmt.pf f
                "uncaught exception trying to send DNS request to uplink: \
                 @[%s@]"
                (Printexc.to_string ex));
          Lwt.return (Error (`Msg "DNS request not sent")))

(* Takes an uplink down: whoever waits for the netvm's address goes on, ARP's
   timer ends, and the pages the netvm has of ours are taken back. May be done
   twice. *)
let disconnect_uplink uplink =
  uplink.let_go ();
  Fragment_cache.clear uplink.fragments;
  U.disconnect uplink.udp >>= fun () ->
  I.disconnect uplink.ip >>= fun () ->
  Arp.disconnect uplink.arp >>= fun () ->
  Eth.disconnect uplink.eth >>= fun () ->
  Netif.disconnect uplink.net

(** Wait for packet from our uplink (we must have an uplink here...). *)
let rec uplink_listen get_ts dns_responses router =
  Lwt_condition.wait router.uplink_connected >>= fun () ->
  match router.uplink with
  | None ->
      Log.err (fun f ->
          f "Uplink is connected but not found in the router, retrying...%!");
      uplink_listen get_ts dns_responses router
  | Some uplink ->
      let listen =
        Lwt.catch
          (fun () ->
            let my_mac = Cstruct.of_string (Macaddr.to_octets (Eth.mac uplink.eth)) in
            (* in place: a frame that came in one page is that page, the
               callback's until it returns (Netif.listen_csum) *)
            Netif.listen_csum ~in_place:true ~accept:has_memory uplink.net
              (fun frame ~csum ~gso_size ->
                let gso_size = netvm_gso_size gso_size in
                (* Handle one Ethernet frame from NetVM: an established TCP
                   flow's, addressed to us, by the fast path *)
                match
                  if Cstruct.length frame >= 54 && Cstruct.BE.get_uint16 frame 12 = 0x0800
                     && Cstruct.BE.get_uint32 frame 0 = Cstruct.BE.get_uint32 my_mac 0
                     && Cstruct.BE.get_uint16 frame 4 = Cstruct.BE.get_uint16 my_mac 4
                  then fast_tcp router ~from_client:None ~csum ~gso_size (Cstruct.shift frame 14)
                  else None
                with
                | Some sent -> sent
                | None ->
                (* The slow path gets a copy, so that nothing in it has to
                   know that the page goes back to the netvm once this
                   returns. The fast path above keeps nothing: it rewrites
                   the frame where it lies and copies it into the client's
                   frame before its promise resolves. A frame above a page
                   came in several and is a copy already. *)
                let frame =
                  let len = Cstruct.length frame in
                  if len > 4096 then frame
                  else begin
                    (* bound: a page, one frame at a time *)
                    let c = Cstruct.create len in
                    Cstruct.blit frame 0 c 0 len;
                    c
                  end
                in
                Eth.input uplink.eth ~arpv4:(Arp.input uplink.arp)
                  ~ipv4:(fun ip ->
                    let accept src =
                      if is_outside router src then check_memory () = `Ok
                      else (
                        dropped outside_drops "internal source" (fun f ->
                            Fmt.pf f
                              "Frame from NetVM has internal source IP address! \
                               (a fragment from %a)"
                              Ipaddr.V4.pp src);
                        false)
                    in
                    match
                      Fragment_cache.input uplink.fragments ~now:(get_ts ()) ~accept ip
                    with
                    | Error e ->
                        dropped outside_drops "unreadable" (fun f ->
                            Fmt.pf f "Ignored unknown IPv4 message from uplink: %a"
                              pp_unreadable (e, ip));
                        Lwt.return ()
                    | Ok None -> Lwt.return_unit
                    | Ok (Some (`IPv4 (header, packet))) -> (
                        let open Udp_packet in
                        Log.debug (fun f ->
                            f "received ipv4 packet from %a on uplink"
                              Ipaddr.V4.pp header.Ipv4_packet.src);
                        let src = header.Ipv4_packet.src in
                        match packet with
                        | `UDP (({ src_port; dst_port; _ } as header), packet)
                          when My_nat.dns_answer router.nat ~src ~src_port ~dst_port ->
                            Log.debug (fun f ->
                                f
                                  "found a DNS packet whose dst_port (%d) was \
                                   in the list of dns_client ports"
                                  header.dst_port);
                            Lwt_mvar.put dns_responses
                              (header, Cstruct.to_string packet)
                        | _ ->
                            (* more than one segment of what is aggregated
                               at all (Segment) *)
                            let gso_size =
                              match packet with
                              | `TCP (tcp, data)
                                when Cstruct.length data > gso_size
                                     && not (tcp.Tcp.Tcp_packet.syn || tcp.rst || tcp.urg) ->
                                  gso_size
                              | _ -> 0
                            in
                            ipv4_from_netvm ~gso_size router (`IPv4 (header, packet))))
                  ~ipv6:(fun _ip -> Lwt.return_unit)
                  frame)
            >|= or_raise "Uplink listen loop" Netif.pp_error)
          (function
            | Lwt.Canceled ->
                (* We can be cancelled if reconnect_uplink is achieved (via the Lwt_condition), so we need to disconnect and broadcast when it's done
               currently we delay 1s as Netif.disconnect is non-blocking... (need to fix upstream?) *)
                Log.info (fun f -> f "disconnecting from our uplink");
                disconnect_uplink uplink >>= fun () ->
                Lwt_condition.broadcast router.uplink_disconnected ();
                Lwt.return_unit
            | e -> Lwt.fail e)
      in
      let reconnect_uplink =
        Lwt_condition.wait router.uplink_disconnect >>= fun () ->
        Log.info (fun f -> f "we need to reconnect to the new uplink");
        Lwt.return_unit
      in
      Lwt.pick [ listen; reconnect_uplink ] >>= fun () ->
      uplink_listen get_ts dns_responses router

(** Connect to our uplink backend (we must have an uplink here...): the device
    [devid], whose backend was [backend] when it was found. Fails if it is
    another device by now. With [client_gso], clients' aggregated frames go to
    it whole if it takes them. *)
let connect ~client_gso ~devid ~backend config =
  let my_ip = config.Dao.our_ip in
  let gateway = config.Dao.netvm_ip in
  let vif = Fmt.str "device/vif/%d" devid in
  Netif.connect ~send_gso:client_gso ~backend (string_of_int devid)
  >>= fun net ->
  Eth.connect net >>= fun eth ->
  Arp.connect eth >>= fun arp ->
  Arp.add_ip arp my_ip >>= fun () ->
  let cidr = Ipaddr.V4.Prefix.make 0 my_ip in
  I.connect ~cidr ~gateway eth arp >>= fun ip ->
  U.connect ip >>= fun udp ->
  let netvm_mac =
    Arp.query arp gateway >>= function
    | Error e ->
        Log.err (fun f -> f "Getting MAC of our NetVM: %a" Arp.pp_error e);
        (* This mac address is a special address used by Qubes when the device
             is not managed by Qubes itself. This can occurs inside a service
             AppVM (e.g. VPN) when the service creates a new interface. *)
        Lwt.return (Macaddr.of_string_exn "fe:ff:ff:ff:ff:ff")
    | Ok mac -> Lwt.return mac
  in
  (* Arp.disconnect leaves a query without an answer for ever, and a client's
     listen loop may be waiting for this one *)
  let gone, leave = Lwt.wait () in
  let let_go () =
    if Lwt.is_sleeping gone then
      Lwt.wakeup_later_exn leave (Failure "our uplink is gone")
  in
  let netvm_mac = Lwt.choose [ netvm_mac; gone ] in
  let interface =
    new netvm_iface eth net netvm_mac ~my_ip ~other_ip:config.Dao.netvm_ip
  in
  let fragments = fragment_cache "the uplink" in
  Log.info (fun f -> f "uplink connected on %s (backend %s)" vif backend);
  let since = Mirage_mtime.elapsed_ns () in
  Lwt.return
    { net; eth; arp; interface; fragments; ip; udp; vif; backend; since; let_go }

(* Resolves, with the reason, once the netvm behind [uplink] is gone or
   replaced. mirage-net-xen's netfront never notices its backend going, and
   a netvm that restarts keeps its IP, so QubesDB shows nothing: the
   restarted netvm is a new domain, so our device gets a new backend path.
   Also when the backend is no longer Connected, or our device is gone. A
   backend whose domain is gone reads as EACCES, not ENOENT: xenstored checks
   the nearest node that still exists, the dead domain's, which we may not
   read (seen on Xen: it escaped as an exception and ended the firewall).
   Any other error says nothing about the uplink: a spurious replacement would
   wait for a fresh device that never comes. The caller has to look again: the
   change we failed to read may have been the last one. *)
let uplink_backend_gone uplink =
  Xen_os.Xs.make () >>= fun xs ->
  Xen_os.Xs.wait xs (fun h ->
      Lwt.catch
        (fun () ->
          Xen_os.Xs.read h (uplink.vif ^ "/backend") >>= fun be ->
          if be <> uplink.backend then
            Lwt.return (Fmt.str "%s has a new backend %s" uplink.vif be)
          else
            Xen_os.Xs.read h (be ^ "/state") >>= fun st ->
            match Xen_os.Device_state.of_string st with
            | Xen_os.Device_state.Connected -> Lwt.fail Xs_protocol.Eagain
            | s ->
                Lwt.return
                  (Fmt.str "the backend of %s is %s" uplink.vif
                     (Xen_os.Device_state.prettyprint s)))
        (function
          | Xs_protocol.Eagain -> Lwt.fail Xs_protocol.Eagain (* keep waiting *)
          | Xs_protocol.Enoent _ ->
              Lwt.return (uplink.vif ^ " or its backend is gone")
          | Xs_protocol.Error "EACCES" ->
              Lwt.return
                ("the backend of " ^ uplink.vif
               ^ " cannot be read: its domain is gone")
          | e -> Lwt.fail e))

(* Waits for a network device whose backend is new and waits for a frontend
   (InitWait): the restarted or new netvm's. While it is Initialising, as
   dom0 makes it, the netvm has yet to write what it can do, and the driver
   would take that for "nothing". Not "a backend path other than the old
   one": a netvm set to none and back without a restart gives the same path
   again. A stale device of a netvm that is gone has no backend state left.
   Its device id is read, not assumed.

   [any] is for the device we were started with, or the first we are given:
   its netvm may be in any state but Initialising. So may that of the device
   we have [tried] already, but for Connected: that would be to our rings of
   then (see start_over). *)
let wait_fresh_vif ?(any = false) ?tried () =
  Xen_os.Xs.make () >>= fun xs ->
  Xen_os.Xs.wait xs (fun h ->
      Lwt.catch
        (fun () -> Xen_os.Xs.directory h "device/vif")
        (function Xs_protocol.Enoent _ -> Lwt.return [] | e -> Lwt.fail e)
      >>= fun ids ->
      let ids = List.sort compare (List.filter_map int_of_string_opt ids) in
      let fresh id =
        Lwt.catch
          (fun () ->
            Xen_os.Xs.read h (Fmt.str "device/vif/%d/backend" id) >>= fun be ->
            Xen_os.Xs.read h (be ^ "/state") >|= fun st ->
            match Xen_os.Device_state.of_string st with
            | Xen_os.Device_state.InitWait -> Some (id, be)
            | Xen_os.Device_state.Initialising -> None
            | st ->
                let again = tried = Some (id, be) in
                if any || (again && st <> Xen_os.Device_state.Connected) then
                  Some (id, be)
                else None)
          (function
            | Xs_protocol.Enoent _ | Xs_protocol.Error "EACCES" ->
                (* gone, or a dead domain's: not this one. After any other
                   error it may well be this one, and nothing need change
                   any more: whoever waits here has to look again. *)
                Lwt.return_none
            | e -> Lwt.fail e)
      in
      Lwt_list.filter_map_s fresh ids >>= function
      | found :: _ -> Lwt.return found
      | [] -> Lwt.fail Xs_protocol.Eagain)

(* For the device of an attempt that failed after we had told the netvm that
   we were connected. Its backend is Connected to the rings of that attempt,
   which are gone, and would neither take others nor wait for a frontend
   again. So the device is closed and started again, as by a driver that is
   loaded anew. Nothing is done to a device that dom0 has made since. *)
let start_over (devid, backend) =
  let ours = Fmt.str "device/vif/%d" devid in
  Xen_os.Xs.make () >>= fun xs ->
  let from before after =
    Lwt.catch
      (fun () ->
        Xen_os.Xs.transaction xs (fun h ->
            Xen_os.Xs.read h (ours ^ "/backend") >>= fun be ->
            Xen_os.Xs.read h (ours ^ "/state") >>= fun st ->
            if be = backend && Xen_os.Device_state.of_string st = before then
              Xen_os.Xs.write h (ours ^ "/state")
                (Xen_os.Device_state.to_string after)
              >|= fun () -> true
            else Lwt.return_false))
      (function Xs_protocol.Enoent _ -> Lwt.return_false | e -> Lwt.fail e)
  in
  let has_let_go () =
    Lwt.catch
      (fun () ->
        Xen_os.Xs.wait xs (fun h ->
            Xen_os.Xs.read h (backend ^ "/state") >>= fun st ->
            match Xen_os.Device_state.of_string st with
            | Xen_os.Device_state.Connected -> Lwt.fail Xs_protocol.Eagain
            | _ -> Lwt.return_unit))
      (function
        | Xs_protocol.Enoent _ | Xs_protocol.Error "EACCES" -> Lwt.return_unit
        | e -> Lwt.fail e)
  in
  from Connected Closed >>= fun closed ->
  (if closed then
     Lwt.pick [ has_let_go (); Mirage_sleep.ns (Duration.of_sec 5) ]
   else Lwt.return_unit)
  >>= fun () ->
  from Closed Initialising >|= ignore

(* Connects to our netvm, however long it takes until there is one. A netvm
   that goes away meanwhile ends the attempt and not the firewall, which would
   have to be started by hand; the next one's device often has another id.
   Under uplink_lock. [first]: see wait_fresh_vif. *)
let connect_uplink ?(first = false) qubesDB router =
  router.uplink_lost <- true;
  let rec remind after =
    Mirage_sleep.ns after >>= fun () ->
    Log.warn (fun f ->
        f "still no uplink: our netvm has no network device for us");
    remind (Duration.of_hour 1)
  in
  let rec again ?tried n =
    let last = ref tried in
    Lwt.catch
      (fun () ->
        (match tried with Some vif -> start_over vif | None -> Lwt.return_unit)
        >>= fun () ->
        Lwt.pick
          [
            wait_fresh_vif ~any:(first && tried = None) ?tried ();
            remind (Duration.of_sec 10);
          ]
        >>= fun (devid, backend) ->
        last := Some (devid, backend);
        Log.info (fun f ->
            f "new network device %d (backend %s)" devid backend);
        Dao.read_network_config qubesDB >>= fun config ->
        connect ~client_gso:router.client_gso ~devid ~backend config >|= fun uplink ->
        (config, uplink))
      (fun e ->
        Log.warn (fun f -> f "uplink: %s; trying again" (Printexc.to_string e));
        Mirage_sleep.ns (Duration.of_sec (min 60 (5 * n))) >>= fun () ->
        again ?tried:!last (n + 1))
  in
  again 1 >>= fun (config, uplink) ->
  Dao.print_network_config config;
  update router ~config ~uplink:(Some uplink) >>= fun () ->
  router.uplink_lost <- false;
  Lwt_condition.broadcast router.uplink_connected ();
  Lwt.return_unit

(* Replaces [old], if it is still our uplink, with one to the netvm we have
   now: uplink_listen takes the old one down (it is listening on it), then
   we wait for the new netvm's device and QubesDB configuration, connect,
   and uplink_listen takes the new one up. One at a time: the same change
   can be noticed through QubesDB (another IP) and through xenstore (another
   backend), and a second trigger mid-replacement would wait for
   uplink_disconnected forever. At most one replacement in 10 s: each one
   leaves an event channel port behind, and the old netfront's pages until
   that netvm has let go of them (Netif.disconnect). *)
let replace_uplink ~why qubesDB router old =
  Lwt_mutex.with_lock router.uplink_lock (fun () ->
      match router.uplink with
      | Some u when u == old ->
          Log.warn (fun f -> f "uplink lost: %s; waiting for our netvm" why);
          router.uplink_lost <- true;
          let disconnected = Lwt_condition.wait router.uplink_disconnected in
          Lwt_condition.broadcast router.uplink_disconnect ();
          Lwt.pick
            [
              disconnected;
              ( Mirage_sleep.ns (Duration.of_sec 5) >>= fun () ->
                Log.warn (fun f ->
                    f "the old uplink did not stop in 5 s; going on");
                (* The loop that would do it ends with a ring the netvm has
                   broken. Netif.connect returns the device it has for an id,
                   so drop the dead one, or the new netvm's device, often the
                   same id, would get it back. *)
                Lwt.catch
                  (fun () -> disconnect_uplink old)
                  (fun _ -> Lwt.return_unit) );
            ]
          >>= fun () ->
          router.uplink <- None;
          let lived = Int64.sub (Mirage_mtime.elapsed_ns ()) old.since in
          let min_life = Duration.of_sec 10 in
          (if lived < min_life then Mirage_sleep.ns (Int64.sub min_life lived)
           else Lwt.return_unit)
          >>= fun () ->
          connect_uplink qubesDB router
      | _ -> Lwt.return_unit (* replaced meanwhile *))

(** Follow our netvm when it restarts or changes: QubesDB shows a new IP only
    for another netvm, so watch our device's backend in xenstore as well. *)
let rec uplink_watch_backend qubesDB router =
  Lwt.catch
    (fun () ->
      match router.uplink with
      | Some uplink ->
          uplink_backend_gone uplink >>= fun why ->
          replace_uplink ~why qubesDB router uplink
      | None -> Lwt_condition.wait router.uplink_connected)
    (fun e ->
      (* never into the main loop: an exception there ends the firewall *)
      Log.err (fun f -> f "uplink watch failed: %s" (Printexc.to_string e));
      Mirage_sleep.ns (Duration.of_sec 5))
  >>= fun () -> uplink_watch_backend qubesDB router

(** Wait Xenstore for our uplink changes (we must have an uplink here...). *)
let uplink_wait_update qubesDB router =
  let rec aux current_db =
    let netvm = "/qubes-gateway" in
    Log.info (fun f -> f "Waiting for netvm changes to %S...%!" netvm);
    Qubes.DB.after qubesDB current_db >>= fun new_db ->
    (match (router.uplink, Qubes.DB.KeyMap.find_opt netvm new_db) with
    | Some uplink, Some netvm
      when not
             (String.equal netvm
                (Ipaddr.V4.to_string uplink.interface#other_ip)) ->
        let why =
          Fmt.str "our netvm IP has changed, before it was %s, now it's: %s"
            (Ipaddr.V4.to_string uplink.interface#other_ip)
            netvm
        in
        replace_uplink ~why qubesDB router uplink
    | None, Some _ when not router.uplink_lost ->
        (* a new interface is attributed to qubes-mirage-firewall. Under the
           lock and checked again: this runs on every QubesDB change *)
        Lwt_mutex.with_lock router.uplink_lock (fun () ->
            if Option.is_some router.uplink || router.uplink_lost then
              Lwt.return_unit
            else (
              Log.info (fun f ->
                  f "Going from netvm not connected to %s%!" netvm);
              connect_uplink ~first:true qubesDB router))
    | None, Some _ ->
        (* replace_uplink is under way and connects to the netvm we have *)
        Lwt.return_unit
    | Some _, None ->
        (* This currently is never triggered :( *)
        Log.info (fun f ->
            f "TODO: Our netvm disapeared, troubles are coming!%!");
        Lwt.return_unit
    | Some _, Some _ (* The new netvm IP is unchanged (it's our old netvm IP) *)
    | None, None ->
        Log.info (fun f ->
            f "QubesDB has changed but not the situation of our netvm!%!");
        Lwt.return_unit)
    >>= fun () -> aux new_db
  in
  aux Qubes.DB.KeyMap.empty
