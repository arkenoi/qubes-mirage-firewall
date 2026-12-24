(* Copyright (C) 2015, Thomas Leonard <thomas.leonard@unikernel.com>
   See the README file for details. *)

let src = Logs.Src.create "my-nat" ~doc:"NAT shim"

module Log = (val Logs.src_log src : Logs.LOG)

type action = [ `NAT | `Redirect of Mirage_nat.endpoint ]

module Nat = Nat_table

module S = Set.Make (struct
  type t = int

  let compare (a : int) (b : int) = compare a b
end)

type side = Nat.side = Client | Uplink

(* [table]: as the clients' packets see it, [uplink]: as the uplink's do *)
type t = { table : Nat.t; uplink : Nat.t; mutable udp_dns : S.t; last_resort_port : int }

let pick_port () = 1024 + Random.int (0xffff - 1024)

let create ~max_entries =
  let tcp_size = 7 * max_entries / 8 in
  let udp_size = max_entries - tcp_size in
  let table = Nat.empty ~tcp_size ~udp_size ~icmp_size:100 in
  let last_resort_port = pick_port () in
  { table; uplink = Nat.of_side Uplink table; udp_dns = S.empty; last_resort_port }

let pick_free_port t proto =
  let rec go retries =
    if retries = 0 then None
    else
      let p = 1024 + Random.int (0xffff - 1024) in
      match proto with
      | `Udp when S.mem p t.udp_dns || p = t.last_resort_port -> go (retries - 1)
      | _ -> Some p
  in
  go 10

let free_udp_port t ~src ~dst ~dst_port =
  let rec go retries =
    if retries = 0 then (t.last_resort_port, Fun.id)
    else
      let src_port =
        Option.value ~default:t.last_resort_port (pick_free_port t `Udp)
      in
      if Nat.is_port_free t.table `Udp ~src ~dst ~src_port ~dst_port then
        let remove =
          if src_port <> t.last_resort_port then (
            t.udp_dns <- S.add src_port t.udp_dns;
            fun () -> t.udp_dns <- S.remove src_port t.udp_dns)
          else Fun.id
        in
        (src_port, remove)
      else go (retries - 1)
  in
  go 10

let dns_port t port = S.mem port t.udp_dns || port = t.last_resort_port

let of_side t = function Client -> t.table | Uplink -> t.uplink

let translate t ~from packet =
  match Nat.translate (of_side t from) packet with
  | Error ((`Untranslated | `TTL_exceeded) as e) ->
      Log.debug (fun f ->
          f "Failed to NAT %a: %a" Nat_packet.pp packet Mirage_nat.pp_error e);
      Error e
  | Ok _ as translated -> translated

let remove_connections t ip = ignore (Nat.remove_connections t.table ip)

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
