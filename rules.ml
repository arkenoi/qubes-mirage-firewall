(* Copyright (C) 2015, Thomas Leonard <thomas.leonard@unikernel.com>
   See the README file for details. *)

(** This module applies firewall rules from QubesDB. *)

open Packet
open Lwt.Infix
module Q = Pf_qubes.Parse_qubes

let src = Logs.Src.create "rules" ~doc:"Firewall rules"

module Log = (val Logs.src_log src : Logs.LOG)

let dns_port = 53

module Classifier = struct
  let matches_port dstports (port : int) =
    match dstports with
    | None -> true
    | Some (Q.Range_inclusive (min, max)) -> min <= port && port <= max

  (* specialtarget=dns: the DNS servers the qubes are given, at port 53. With any
     other dstports= there is nothing it could match (Qubes' own agent makes no
     nftables rule of it). *)
  let matches_target rule dns_servers packet =
    match (rule.Q.specialtarget, rule.Q.dstports) with
    | None, _ -> true
    | Some `dns, (None | Some (Q.Range_inclusive (53, 53))) -> (
        List.mem packet.ipv4_header.Ipv4_packet.dst dns_servers
        &&
        match packet.transport_header with
        | `TCP header -> header.Tcp.Tcp_packet.dst_port = dns_port
        | `UDP header -> header.Udp_packet.dst_port = dns_port
        | `ICMP _ -> false)
    | Some `dns, Some _ -> false

  let matches_proto rule packet =
    match rule.Q.proto with
    | None -> true
    | Some rule_proto -> (
        match (rule_proto, packet.transport_header) with
        | `tcp, `TCP header ->
            matches_port rule.Q.dstports header.Tcp.Tcp_packet.dst_port
        | `udp, `UDP header ->
            matches_port rule.Q.dstports header.Udp_packet.dst_port
        | `icmp, `ICMP header -> (
            match rule.Q.icmp_type with
            | None -> true
            | Some rule_icmp_type ->
                0
                = compare rule_icmp_type
                  @@ Icmpv4_wire.ty_to_int header.Icmpv4_packet.ty)
        | _, _ -> false)

  let matches_dest dns_client rule packet =
    let ip = packet.ipv4_header.Ipv4_packet.dst in
    match rule.Q.dst with
    | `any -> Lwt.return @@ `Match rule
    | `hosts subnet ->
        Lwt.return
        @@
        if Ipaddr.Prefix.mem Ipaddr.(V4 ip) subnet then `Match rule
        else `No_match
    | `dnsname name -> (
        Log.debug (fun f -> f "Resolving %a" Domain_name.pp name);
        dns_client name >|= function
        | Ok (_ttl, found_ips) ->
            if Ipaddr.V4.Set.mem ip found_ips then `Match rule else `No_match
        | Error (`Msg m) ->
            (* Nobody knows whether this packet is one the rule is about. What
               it was to stop must not get out by a later rule, so a rule that
               drops matches then, and one that accepts does not. *)
            let result, so =
              match rule.Q.action with
              | Q.Drop -> (`Match rule, "dropping what it may be about")
              | Q.Accept -> (`No_match, "ignoring the rule")
            in
            let (`Client client) = packet.src in
            Fw_utils.(limited_log (of_kind client#drops (string_of_int rule.Q.number)))
              ~now:(Mirage_mtime.elapsed_ns ()) (fun suppressed ->
                Log.warn (fun f ->
                    f
                      "Could not resolve the name in rule %a of %a: %s (%S) (%d \
                       more since the last such message)"
                      Q.pp_rule rule Ipaddr.V4.pp client#other_ip so m suppressed));
            result)
end

let find_first_match dns_client dns_servers packet acc rule =
  match acc with
  | `No_match ->
      if
        Classifier.matches_target rule dns_servers packet
        && Classifier.matches_proto rule packet
      then
        Classifier.matches_dest dns_client rule packet
      else Lwt.return `No_match
  | q -> Lwt.return q

(* Does the packet match our rules? *)
let classify_client_packet dns_client dns_servers
    (packet : ([ `Client of Fw_utils.client_link ], _) Packet.t) =
  let (`Client client_link) = packet.src in
  let rules = client_link#get_rules in
  Lwt_list.fold_left_s
    (find_first_match dns_client dns_servers packet)
    `No_match rules
  >|= function
  | `No_match -> `Drop (lazy "No matching rule; assuming default drop")
  | `Match { Q.action = Q.Accept; _ } -> `Accept
  | `Match ({ Q.action = Q.Drop; _ } as rule) ->
      `Drop
        (lazy
          (Format.asprintf "rule number %a explicitly drops this packet" Q.pp_rule
             rule))

let translate_accepted_packets dns_client dns_servers packet =
  classify_client_packet dns_client dns_servers packet >|= function
  | `Accept -> `NAT
  | `Drop s -> `Drop s

(** Packets from the private interface that don't match any NAT table entry are
    being checked against the fw rules here *)
let from_client dns_client dns_servers
    (packet : ([ `Client of Fw_utils.client_link ], _) Packet.t) :
    Packet.action Lwt.t =
  match packet with
  | { dst = `External _; _ } | { dst = `NetVM; _ } ->
      translate_accepted_packets dns_client dns_servers packet
  | { dst = `Firewall; _ } ->
      Lwt.return @@ `Drop (lazy "packet addressed to firewall itself")
  | { dst = `Client _; _ } ->
      classify_client_packet dns_client dns_servers packet
  | _ -> Lwt.return @@ `Drop (lazy "could not classify packet")

(** Packets from the outside world that don't match any NAT table entry are
    being dropped by default *)
let from_netvm (_packet : ([ `NetVM | `External of _ ], _) Packet.t) :
    Packet.action Lwt.t =
  Lwt.return @@ `Drop (lazy "drop by default")
