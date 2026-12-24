(* Copyright (C) 2015, Thomas Leonard <thomas.leonard@unikernel.com>
   See the README file for details. *)

let src = Logs.Src.create "my-nat" ~doc:"NAT shim"

module Log = (val Logs.src_log src : Logs.LOG)

type action = [ `NAT | `Redirect of Mirage_nat.endpoint ]

module Nat = Nat_table

module Ports = Map.Make (Int)

type side = Nat.side = Client | Uplink

(* [table]: as the clients' packets see it, [uplink]: as the uplink's do.
   [udp_dns]: the ports of the firewall's own queries, with the server and its
   port each has asked. [last_resort_port] is for the queries for which no
   other port was found, and never a connection's. *)
type t = {
  table : Nat.t;
  uplink : Nat.t;
  mutable udp_dns : (Ipaddr.V4.t * int) Ports.t;
  last_resort_port : int;
}

let seed s =
  Nat_table.seed_hash (Int64.to_int (String.get_int64_le s 0));
  Random.full_init (Array.init (String.length s - 8) (fun i -> Char.code s.[8 + i]))

let pick_port () = 1024 + Random.int (0xffff - 1024)

let create ~max_entries =
  let tcp_size = 7 * max_entries / 8 in
  let udp_size = max_entries - tcp_size in
  let table = Nat.empty ~tcp_size ~udp_size ~icmp_size:100 in
  let last_resort_port = pick_port () in
  { table; uplink = Nat.of_side Uplink table; udp_dns = Ports.empty; last_resort_port }

let pick_free_port t proto =
  let rec go retries =
    if retries = 0 then None
    else
      let p = 1024 + Random.int (0xffff - 1024) in
      match proto with
      | `Udp when Ports.mem p t.udp_dns || p = t.last_resort_port -> go (retries - 1)
      | _ -> Some p
  in
  go 10

let free_udp_port t ~src ~dst ~dst_port =
  let ask port =
    t.udp_dns <- Ports.add port (dst, dst_port) t.udp_dns;
    (* the last resort can be another query's at the same time: it stays *)
    ( port,
      if port = t.last_resort_port then Fun.id
      else fun () -> t.udp_dns <- Ports.remove port t.udp_dns )
  in
  let rec go retries =
    if retries = 0 then ask t.last_resort_port
    else
      let port =
        Option.value ~default:t.last_resort_port (pick_free_port t `Udp)
      in
      (* free is one to which the server sends no connection its answers *)
      if Nat.is_port_free t.table `Udp ~src:dst ~dst:src ~src_port:dst_port ~dst_port:port
      then ask port
      else go (retries - 1)
  in
  go 10

let dns_answer t ~src ~src_port ~dst_port =
  match Ports.find_opt dst_port t.udp_dns with
  | Some (server, port) -> port = src_port && Ipaddr.V4.compare server src = 0
  | None -> false

let of_side t = function Client -> t.table | Uplink -> t.uplink

let translate t ~from packet =
  match Nat.translate (of_side t from) packet with
  | Error ((`Untranslated | `TTL_exceeded) as e) ->
      Log.debug (fun f ->
          f "Failed to NAT %a: %a" Nat_packet.pp packet Mirage_nat.pp_error e);
      Error e
  | Ok _ as translated -> translated

let remove_connections t ip = ignore (Nat.remove_connections t.table ip)

let remove_connections_to t ip = Nat.remove_connections_to t.table ip

let add_new_flow t ~xl_host action packet =
  let proto =
    match packet with
    | `IPv4 (_, `TCP _) -> `Tcp
    | `IPv4 (_, `UDP _) -> `Udp
    | `IPv4 (_, `ICMP _) -> `Icmp
  in
  match
    Nat.add t.table packet xl_host (fun () -> pick_free_port t proto) action
  with
  | Error `Overlap -> Error "Too many retries"
  | Error `Cannot_NAT -> Error "Cannot NAT this packet"
  | Ok () ->
      Log.debug (fun f -> f "Updated NAT table: %a" Nat.pp_summary t.table);
      Result.map_error
        (fun _ -> "No NAT entry, even after adding one!")
        (translate t ~from:Client packet)

(* [Nat.add] is only for a flow the table does not know. One it knows
   already has its port; [Nat.add] would draw others for it, refuse each
   that is free, and take the first that another flow to the same server
   has, whose answers would then come here. *)
let add_nat_rule_and_translate t ~xl_host action packet =
  match Nat.translate t.table packet with
  | Ok packet -> Ok packet
  | Error `TTL_exceeded -> Error "TTL exceeded"
  | Error `Untranslated -> add_new_flow t ~xl_host action packet

let lookup_tcp t ~from ch = Nat.lookup_tcp (of_side t from) ch
let sizes t = Nat.sizes t.table
