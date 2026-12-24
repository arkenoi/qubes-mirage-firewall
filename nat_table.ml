(* The NAT table: mirage-nat's Mirage_nat_lru with its storage on Lru.M (a
   hash table and a doubly linked list) and a hash and equality for the
   table's keys, instead of Lru.F, a functional priority search queue
   ordered by Stdlib.compare whose promote copies a path of the tree on
   every packet. Lookups and promotes cost the same whatever the table
   holds, and allocate nothing. The semantics are Mirage_nat_lru's: the
   same entries are kept and the same least recently used ones evicted
   (test/unit/nat_test.ml checks it against Mirage_nat_lru). *)

type 'a channel = Ipaddr.V4.t * Ipaddr.V4.t * 'a

(* Which side a packet comes from. Of the two entries of a connection, a
   client's packets match only the one for the way out, whose source is the
   client's own address, and the uplink's only the one for the way back. A
   client with the address of another's server would answer that one
   otherwise, and no rule be asked. *)
type side = Client | Uplink

type 'a entry = { from : side; to_ : 'a channel option (* always Some *) }

module W (T : sig type t end) = struct type t = T.t let weight _ = 1 end

let i32 x = Int32.to_int (Ipaddr.V4.to_int32 x) land 0xffff_ffff

(* The keys' hash. Hashtbl picks a bucket from the hash's low bits, so
   every field has to reach them, and no field may cancel another out:
   each field is hashed in turn, with the hash so far as the seed, and the
   first with a secret drawn at boot. Hashtbl.hash of one int holding two
   fields is no such mix: on 64-bit, caml_hash folds the int's high half
   into its low half with xor before mixing, so a key's hash depended only
   on (address xor port) for each end, and a client connecting from one
   source port to 203.0.x.y, port x*256+y, put all its flows into one
   bucket. The secret keeps a client from predicting which keys share a
   bucket under this hash (a fixed seed would not); it does nothing about
   folding, which hashing each field apart does. *)
let seed = ref 0
let seeded = ref false

let seed_hash s =
  if not !seeded then begin
    seed := s;
    seeded := true
  end

let hash3 a b c = Hashtbl.seeded_hash (Hashtbl.seeded_hash (Hashtbl.seeded_hash !seed a) b) c

module PortsH = struct
  type t = (Mirage_nat.port * Mirage_nat.port) channel
  let equal ((a1, b1, (c1, d1)) : t) ((a2, b2, (c2, d2)) : t) =
    c1 = c2 && d1 = d2 && Ipaddr.V4.compare a1 a2 = 0 && Ipaddr.V4.compare b1 b2 = 0
  (* both ports, 16 bits each, in one 32-bit int: nothing to fold *)
  let hash ((a, b, (c, d)) : t) = hash3 (i32 a) (i32 b) ((c lsl 16) lor d)
end
module IdH = struct
  type t = Cstruct.uint16 channel
  let equal ((a1, b1, c1) : t) ((a2, b2, c2) : t) =
    c1 = c2 && Ipaddr.V4.compare a1 a2 = 0 && Ipaddr.V4.compare b1 b2 = 0
  let hash ((a, b, c) : t) = hash3 (i32 a) (i32 b) c
end

module Port_cache = Lru.M.Make (PortsH) (W (struct type t = (Mirage_nat.port * Mirage_nat.port) entry end))
module Id_cache = Lru.M.Make (IdH) (W (struct type t = Cstruct.uint16 entry end))

module Storage = struct
  type tables = {
    tcp_size : int; udp_size : int; icmp_size : int;
    mutable tcp : Port_cache.t; mutable udp : Port_cache.t; mutable icmp : Id_cache.t;
  }

  (* as the packets of one side see them *)
  type t = { tables : tables; side : side }

  module Subtable (L : sig
      type transport_channel
      module LRU : Lru.M.S with type k = transport_channel channel and type v = transport_channel entry
      val table : tables -> LRU.t
    end) = struct
    type transport_channel = L.transport_channel
    type nonrec channel = transport_channel channel
    let lookup t key =
      let table = L.table t.tables in
      match L.LRU.find key table with
      | Some e when e.from = t.side -> L.LRU.promote key table; e.to_
      | _ -> None
    (* [mappings]: the way out, then the way back *)
    let insert t mappings =
      let table = L.table t.tables in
      match mappings with
      | [] -> Ok ()
      | m :: ms ->
        let known (src, _dst) = L.LRU.mem src table in
        let first_known = known m in
        if List.exists (fun x -> known x <> first_known) ms then Error `Overlap
        else begin
          List.iteri (fun i (a, b) ->
              L.LRU.add a { from = (if i = 0 then Client else Uplink); to_ = Some b } table) mappings;
          L.LRU.trim table;
          Ok ()
        end
    let delete t mappings = let table = L.table t.tables in List.iter (fun m -> L.LRU.remove m table) mappings
    let pp f t = Fmt.pf f "%d/%d" (L.LRU.size t) (L.LRU.capacity t)
  end

  module TCP = Subtable (struct type transport_channel = Mirage_nat.port * Mirage_nat.port
      module LRU = Port_cache let table t = t.tcp end)
  module UDP = Subtable (struct type transport_channel = Mirage_nat.port * Mirage_nat.port
      module LRU = Port_cache let table t = t.udp end)
  module ICMP = Subtable (struct type transport_channel = Cstruct.uint16
      module LRU = Id_cache let table t = t.icmp end)

  let reset { tables = t; _ } =
    t.tcp <- Port_cache.create t.tcp_size; t.udp <- Port_cache.create t.udp_size;
    t.icmp <- Id_cache.create t.icmp_size

  let remove_connections { tables = t; _ } ip =
    let (=) a b = Ipaddr.V4.compare a b = 0 in
    let sweep fold remove f table =
      let doomed, freed = fold (fun ((src, _, _) as k) e (d, fr) ->
          let src', _, data = Option.get e.to_ in
          if ip = src then (k :: d, f data :: fr)
          else if ip = src' then (k :: d, fr) else (d, fr)) ([], []) table in
      List.iter (fun k -> remove k table) doomed; List.rev freed in
    let tcp = sweep Port_cache.fold Port_cache.remove fst t.tcp in
    let udp = sweep Port_cache.fold Port_cache.remove fst t.udp in
    let icmp = sweep Id_cache.fold Id_cache.remove (fun x -> x) t.icmp in
    Mirage_nat.{ tcp; udp; icmp }

  let empty ~tcp_size ~udp_size ~icmp_size =
    if not !seeded then invalid_arg "Nat_table.empty: no seed_hash yet";
    { tables = { tcp_size; udp_size; icmp_size; tcp = Port_cache.create tcp_size;
                 udp = Port_cache.create udp_size; icmp = Id_cache.create icmp_size };
      side = Client }

  let pp_summary f { tables = t; _ } = Fmt.pf f "NAT{tcp:%a udp:%a icmp:%a}" TCP.pp t.tcp UDP.pp t.udp ICMP.pp t.icmp

  let is_port_free { tables = t; _ } protocol ~src ~dst ~src_port ~dst_port =
    not (match protocol with
        | `Tcp -> Port_cache.mem (src, dst, (src_port, dst_port)) t.tcp
        | `Udp -> Port_cache.mem (src, dst, (src_port, dst_port)) t.udp
        | `Icmp -> Id_cache.mem (src, dst, src_port) t.icmp)
end

include Nat_rewrite.Make (Storage)
let empty = Storage.empty
let of_side side t = { t with Storage.side }
let pp_summary = Storage.pp_summary
let lookup_tcp t ch = Storage.TCP.lookup t ch

(* the keys' hashes, for the tests *)
let hash_ports = PortsH.hash
let hash_id = IdH.hash

(* entries, for the log *)
let sizes { Storage.tables = t; _ } = Storage.(Port_cache.size t.tcp, Port_cache.size t.udp, Id_cache.size t.icmp)
