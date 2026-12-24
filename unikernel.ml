(* Copyright (C) 2015, Thomas Leonard <thomas.leonard@unikernel.com>
   See the README file for details. *)

open Lwt
open Qubes
open Cmdliner

let src = Logs.Src.create "unikernel" ~doc:"Main unikernel code"

module Log = (val Logs.src_log src : Logs.LOG)

let nat_table_size =
  let doc =
    Arg.info ~doc:"The number of NAT entries to allocate." [ "nat-table-size" ]
  in
  Mirage_runtime.register_arg Arg.(value & opt int 5_000 doc)

let ipv4 =
  let doc = Arg.info ~doc:"Manual IP setting." [ "ipv4" ] in
  Mirage_runtime.register_arg Arg.(value & opt string "0.0.0.0" doc)

let ipv4_gw =
  let doc = Arg.info ~doc:"Manual Gateway IP setting." [ "ipv4-gw" ] in
  Mirage_runtime.register_arg Arg.(value & opt string "0.0.0.0" doc)

let ipv4_dns =
  let doc = Arg.info ~doc:"Manual DNS IP setting." [ "ipv4-dns" ] in
  Mirage_runtime.register_arg Arg.(value & opt string "10.139.1.1" doc)

let ipv4_dns2 =
  let doc = Arg.info ~doc:"Manual Second DNS IP setting." [ "ipv4-dns2" ] in
  Mirage_runtime.register_arg Arg.(value & opt string "10.139.1.2" doc)

(* EXPERIMENTAL, off by default: never run on Xen. *)
let client_gso =
  let doc =
    Arg.info
      ~doc:
        "Take GSO frames from client qubes (feature-gso-tcpv4): TCP of up to 64 KB in one \
         frame, which goes on in one piece to a netvm or a client that takes such frames, and \
         in segments of the sender's size to one that does not. EXPERIMENTAL."
      [ "client-gso" ]
  in
  Mirage_runtime.register_arg Arg.(value & opt bool false doc)

module Dns_client = Dns_client.Make (My_dns)

(* Set up networking and listen for incoming packets. *)
let network dns_client dns_responses dns_servers qubesDB router =
  (* Report success *)
  Dao.set_iptables_error qubesDB "" >>= fun () ->
  (* Handle packets from both networks *)
  Lwt.choose
    [
      Dispatcher.wait_clients Mirage_mtime.elapsed_ns dns_client dns_servers
        qubesDB router;
      Dispatcher.uplink_wait_update qubesDB router;
      Dispatcher.uplink_watch_backend qubesDB router;
      Dispatcher.uplink_listen Mirage_mtime.elapsed_ns dns_responses router;
    ]

(* The firewall, once both agents are connected. *)
let run qrexec qubesDB =
  let open Lwt.Syntax in
  (* Set up networking *)
  (* A secret seed for the NAT table's hash, before the first table; main.ml
     has initialised Mirage_crypto_rng by now. *)
  Nat_table.seed_hash
    (Int64.to_int (String.get_int64_le (Mirage_crypto_rng.generate 8) 0));
  let nat = My_nat.create ~max_entries:(nat_table_size ()) in

  let netvm_ip = Ipaddr.V4.of_string_exn (ipv4_gw ()) in
  let our_ip = Ipaddr.V4.of_string_exn (ipv4 ()) in
  let dns = Ipaddr.V4.of_string_exn (ipv4_dns ()) in
  let dns2 = Ipaddr.V4.of_string_exn (ipv4_dns2 ()) in

  let zero_ip = Ipaddr.V4.any in

  let network_config =
    if netvm_ip = zero_ip && our_ip = zero_ip then (
      (* Read network configuration from QubesDB *)
      Dao.read_network_config qubesDB
      >>= fun config ->
      if config.netvm_ip = zero_ip || config.our_ip = zero_ip then
        Log.info (fun f ->
            f
              "We currently have no netvm nor command line for setting it up, \
               aborting...");
      assert (config.netvm_ip <> zero_ip && config.our_ip <> zero_ip);
      Lwt.return config)
    else
      let config : Dao.network_config =
        { from_cmdline = true; netvm_ip; our_ip; dns; dns2 }
      in
      Lwt.return config
  in
  network_config >>= fun config ->
  (* We now must have a valid netvm IP address and our IP address or crash *)
  Dao.print_network_config config;

  (* Set up client-side networking *)
  let* clients = Client_eth.create config in

  (* Set up routing between networks and hosts *)
  let router =
    Dispatcher.create ~client_gso:(client_gso ()) ~config ~clients ~nat ~uplink:None
  in

  let send_dns_query = Dispatcher.send_dns_client_query router in
  let dns_mvar = Lwt_mvar.create_empty () in
  let nameservers = (`Udp, [ (config.Dao.dns, 53); (config.Dao.dns2, 53) ]) in
  let dns_client =
    Dns_client.create ~nameservers (router, send_dns_query, dns_mvar)
  in

  let dns_servers = [ config.Dao.dns; config.Dao.dns2 ] in
  let net_listener =
    network
      (Dns_client.getaddrinfo dns_client Dns.Rr_map.A)
      dns_mvar dns_servers qubesDB router
  in

  (* Report memory usage to XenStore *)
  Memory_pressure.init ();
  (* The [net] line, once a minute *)
  Lwt.async (fun () -> Netstat.report (fun () -> My_nat.sizes router.Dispatcher.nat));
  (* Run until something fails or we get a shutdown request. *)
  Lwt.choose
    [
      RExec.listen qrexec ~handler:Command.handler ();
      net_listener;
      Misc.shutdown;
    ]
  >>= fun () ->
  (* Give the console daemon time to show any final log messages. *)
  Mirage_sleep.ns (1.0 *. 1e9 |> Int64.of_float)

(* Main unikernel entry point (called from auto-generated main.ml). *)
let start () =
  let open Lwt.Syntax in
  Lwt.async_exception_hook :=
    Fw_utils.async_exception ~previous:!Lwt.async_exception_hook;
  let start_time = Mirage_mtime.elapsed_ns () in
  (* Start qrexec agent and QubesDB agent in parallel *)
  let* qrexec = RExec.connect ~domid:0 () in
  let* qubesDB = DB.connect ~domid:0 () in
  let startup_time =
    let ( - ) = Int64.sub in
    let time_in_ns = Mirage_mtime.elapsed_ns () - start_time in
    Int64.to_float time_in_ns /. 1e9
  in
  Log.info (fun f ->
      f "QubesDB and qrexec agents connected in %.3f s" startup_time);
  (* Without QubesDB the firewall would keep the rules and the netvm it has
     for ever: it ends instead, and Qubes shows a qube that is not running. *)
  Lwt.choose [ DB.listener qubesDB; run qrexec qubesDB ]
