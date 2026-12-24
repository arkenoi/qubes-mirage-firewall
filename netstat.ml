(* The [net] line, once a minute: frames a second, bytes a second and the
   average frame each way on the uplink and with the clients (all of them
   summed); the listen loops' wake-ups and the frames received per wake-up;
   the event-channel notifications sent, the grant copies made and the
   hypercalls that made them (patches/mirage-net-xen/10 batches them); minor
   and major collections; the NAT table's entries; the memory that holds
   frames for clients which have not taken them yet, and the frames dropped
   because one of them, or all of them together, held too much; and the
   packets dropped because memory was short. From counters mirage-net-xen
   keeps for it (Netif.Totals, patches/mirage-net-xen/03) and others the
   firewall keeps anyway. On Xen a forwarder pays per frame and per wake-up
   more than per byte, so this is what its CPU goes to. *)

let src = Logs.Src.create "net" ~doc:"Traffic counters"

module Log = (val Logs.src_log src : Logs.LOG)

type side = { rx_frames : int; rx_bytes : int; tx_frames : int; tx_bytes : int; wakes : int }

type t = {
  at : int64; (* ns *)
  uplink : side;
  clients : side;
  notifications : int;
  grant_copies : int;
  copy_hypercalls : int;
  waiting : int; (* bytes, now *)
  waiting_dropped : int;
  minor : int;
  major : int;
  memory_drops : int;
}

let side (s : Netif.Totals.side) =
  { rx_frames = s.rx_frames; rx_bytes = s.rx_bytes; tx_frames = s.tx_frames; tx_bytes = s.tx_bytes; wakes = s.wakes }

let take ~now =
  let gc = Gc.quick_stat () in
  {
    at = now;
    uplink = side Netif.Totals.frontends;
    clients = side Netif.Totals.backends;
    notifications = !Netif.Totals.notifications;
    grant_copies = !Netif.Totals.grant_copies;
    copy_hypercalls = !Netif.Totals.copy_hypercalls;
    waiting = !Netif.Totals.waiting;
    waiting_dropped = !Netif.Totals.waiting_dropped;
    minor = gc.Gc.minor_collections;
    major = gc.Gc.major_collections;
    memory_drops = !Memory_pressure.critical_drops;
  }

let part name secs frames bytes =
  Printf.sprintf "%s=%.0f/s %.1fKB/s avg %dB" name (float frames /. secs)
    (float bytes /. secs /. 1024.) (if frames = 0 then 0 else bytes / frames)

(* frames received per listen-loop wake-up, both sides together: each
   forwarded frame is received once *)
let per_wake c p =
  let wakes = c.uplink.wakes - p.uplink.wakes + c.clients.wakes - p.clients.wakes in
  if wakes = 0 then 0.
  else
    float (c.uplink.rx_frames - p.uplink.rx_frames + c.clients.rx_frames - p.clients.rx_frames)
    /. float wakes

let line ~prev:p ~cur:c ~nat:(tcp, udp, icmp) =
  let secs = Float.max 1. (Int64.to_float (Int64.sub c.at p.at) /. 1e9) in
  let rate a b = float (a - b) /. secs in
  Printf.sprintf
    "[net] %s, %s; %s, %s; wakes uplink=%.0f/s clients=%.0f/s frames/wake=%.2f; \
     notifications=%.0f/s grant-copies=%.0f/s in %.0f/s hypercalls; gc minor=%d major=%d; nat tcp=%d udp=%d \
     icmp=%d; client-queues=%dKB dropped=%d; memory-drops=%d"
    (part "uplink-rx" secs (c.uplink.rx_frames - p.uplink.rx_frames) (c.uplink.rx_bytes - p.uplink.rx_bytes))
    (part "uplink-tx" secs (c.uplink.tx_frames - p.uplink.tx_frames) (c.uplink.tx_bytes - p.uplink.tx_bytes))
    (part "client-rx" secs (c.clients.rx_frames - p.clients.rx_frames) (c.clients.rx_bytes - p.clients.rx_bytes))
    (part "client-tx" secs (c.clients.tx_frames - p.clients.tx_frames) (c.clients.tx_bytes - p.clients.tx_bytes))
    (rate c.uplink.wakes p.uplink.wakes) (rate c.clients.wakes p.clients.wakes)
    (per_wake c p)
    (rate c.notifications p.notifications) (rate c.grant_copies p.grant_copies)
    (rate c.copy_hypercalls p.copy_hypercalls)
    (c.minor - p.minor) (c.major - p.major) tcp udp icmp ((c.waiting + 1023) / 1024)
    (c.waiting_dropped - p.waiting_dropped) (c.memory_drops - p.memory_drops)

(* Log the line every [interval] for ever. Nothing in here may end or fail:
   it runs beside the firewall, under Lwt.async. *)
let report ?(interval = Duration.of_min 1) nat_sizes =
  let open Lwt.Infix in
  let rec loop prev =
    Lwt.catch
      (fun () ->
        Mirage_sleep.ns interval >|= fun () ->
        let cur = take ~now:(Mirage_mtime.elapsed_ns ()) in
        Log.info (fun f -> f "%s" (line ~prev ~cur ~nat:(nat_sizes ())));
        cur)
      (fun _ -> Lwt.return prev)
    >>= loop
  in
  loop (take ~now:(Mirage_mtime.elapsed_ns ()))
