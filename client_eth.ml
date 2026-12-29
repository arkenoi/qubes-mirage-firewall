(* Copyright (C) 2016, Thomas Leonard <thomas.leonard@unikernel.com>
   See the README file for details. *)

open Fw_utils
open Lwt.Infix

let src =
  Logs.Src.create "client_eth" ~doc:"Ethernet networks for NetVM clients"

module Log = (val Logs.src_log src : Logs.LOG)

type t = {
  mutable iface_of_ip : client_link Ipaddr.V4.Map.t;
  changed : unit Lwt_condition.t; (* Fires when [iface_of_ip] changes. *)
  my_ip : Ipaddr.V4.t;
      (* The IP that clients are given as their default gateway. *)
}

type host = [ `Client of client_link | `Firewall | `External of Ipaddr.t ]

let create config =
  let changed = Lwt_condition.create () in
  let my_ip = config.Dao.our_ip in
  Lwt.return { iface_of_ip = Ipaddr.V4.Map.empty; my_ip; changed }

let client_gw t = t.my_ip

let add_client ?(wanted = fun () -> true) t iface =
  let ip = iface#other_ip in
  let rec aux () =
    if not (wanted ()) then Lwt.fail Lwt.Canceled
    else match Ipaddr.V4.Map.find_opt ip t.iface_of_ip with
    | Some old ->
        (* Wait for old client to disappear before adding one with the same IP address.
         Otherwise, its [remove_client] call will remove the new client instead. *)
        Log.info (fun f ->
            f ~header:iface#log_header
              "Waiting for old client %s to go away before accepting new one"
              old#log_header);
        Lwt_condition.wait t.changed >>= aux
    | None ->
        t.iface_of_ip <- t.iface_of_ip |> Ipaddr.V4.Map.add ip iface;
        Lwt_condition.broadcast t.changed ();
        Lwt.return_unit
  in
  aux ()

let remove_client t iface =
  let ip = iface#other_ip in
  (* Remove only our own entry: [iface] may never have been admitted, so the entry
     under [ip] can belong to a live client. An HVM hits this routinely - its two
     vifs share an IP and the lower domid is cleaned first. *)
  (match Ipaddr.V4.Map.find_opt ip t.iface_of_ip with
   | Some cur when cur == iface ->
     t.iface_of_ip <- t.iface_of_ip |> Ipaddr.V4.Map.remove ip
   | _ -> ());
  Lwt_condition.broadcast t.changed ()

let lookup t ip = Ipaddr.V4.Map.find_opt ip t.iface_of_ip

let classify t ip =
  match ip with
  | Ipaddr.V6 _ -> `External ip
  | Ipaddr.V4 ip4 -> (
      if ip4 = t.my_ip then `Firewall
      else
        match lookup t ip4 with
        | Some client_link -> `Client client_link
        | None -> `External ip)

let resolve t : host -> Ipaddr.t = function
  | `Client client_link -> Ipaddr.V4 client_link#other_ip
  | `Firewall -> Ipaddr.V4 t.my_ip
  | `External addr -> addr

module ARP = struct
  type arp = { net : t; client_link : client_link }

  (* A client can send these messages at any rate: a line a minute of each kind *)
  let limited t kind log =
    limited_log (of_kind t.client_link#drops kind) ~now:(Mirage_mtime.elapsed_ns ()) log

  let lookup t ip =
    if ip = t.net.my_ip then Some t.client_link#my_mac
    else if (Ipaddr.V4.to_octets ip).[3] = '\x01' then (
      limited t "ARP 5022" (fun suppressed ->
          Log.info (fun f ->
              f ~header:t.client_link#log_header
                "Request for %a is invalid, but pretending it's me (see Qubes \
                 issue #5022) (%d more since the last such message)"
                Ipaddr.V4.pp ip suppressed));
      Some t.client_link#my_mac)
    else None
  (* We're now treating client networks as point-to-point links,
     so we no longer respond on behalf of other clients. *)
  (*
    else match Ipaddr.V4.Map.find_opt ip t.net.iface_of_ip with
    | Some client_iface -> Some client_iface#other_mac
    | None -> None
     *)

  let create ~net client_link = { net; client_link }

  let input_query t arp =
    let req_ipv4 = arp.Arp_packet.target_ip in
    let pf (f : ?header:string -> ?tags:_ -> _) fmt =
      f ~header:t.client_link#log_header ("who-has %a? " ^^ fmt) Ipaddr.V4.pp
        req_ipv4
    in
    if req_ipv4 = t.client_link#other_ip then (
      limited t "ARP own" (fun suppressed ->
          Log.info (fun f ->
              pf f "ignoring request for client's own IP (%d more since the last such message)"
                suppressed));
      None)
    else (
      limited t "ARP who-has" (fun suppressed ->
          Log.info (fun f ->
              pf f "responding with %a (%d more since the last such message)" Macaddr.pp
                t.client_link#my_mac suppressed));
      Some
        {
          Arp_packet.operation = Arp_packet.Reply;
          (* The Target Hardware Address and IP are copied from the request *)
          target_ip = arp.Arp_packet.source_ip;
          target_mac = arp.Arp_packet.source_mac;
          source_ip = req_ipv4;
          source_mac = t.client_link#my_mac;
        })

  let input_gratuitous t arp =
    let source_ip = arp.Arp_packet.source_ip in
    let source_mac = arp.Arp_packet.source_mac in
    let header = t.client_link#log_header in
    match lookup t source_ip with
    | Some real_mac when Macaddr.compare source_mac real_mac = 0 ->
        limited t "ARP update" (fun suppressed ->
            Log.info (fun f ->
                f ~header
                  "client suggests updating %s -> %s (as expected) (%d more since the last \
                   such message)"
                  (Ipaddr.V4.to_string source_ip)
                  (Macaddr.to_string source_mac) suppressed))
    | Some other_mac ->
        limited t "ARP wrong MAC" (fun suppressed ->
            Log.warn (fun f ->
                f ~header
                  "client suggests incorrect update %s -> %s (should be %s) (%d more since \
                   the last such message)"
                  (Ipaddr.V4.to_string source_ip)
                  (Macaddr.to_string source_mac)
                  (Macaddr.to_string other_mac) suppressed))
    | None ->
        limited t "ARP wrong IP" (fun suppressed ->
            Log.warn (fun f ->
                f ~header
                  "client suggests incorrect update %s -> %s (unexpected IP) (%d more since \
                   the last such message)"
                  (Ipaddr.V4.to_string source_ip)
                  (Macaddr.to_string source_mac) suppressed))

  let input t arp =
    let op = arp.Arp_packet.operation in
    match op with
    | Arp_packet.Request -> input_query t arp
    | Arp_packet.Reply ->
        input_gratuitous t arp;
        None
end
