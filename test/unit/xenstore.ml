(* Stands in for mirage-net-xen's Xenstore.Make: the tests build both ends
   of each vif directly (Netif.test_front / test_back), so nothing here is
   ever consulted. *)
module Make (_ : sig end) = struct
  let no _ = failwith "xenstore is not simulated"
  let read_frontend_mac = no
  let read_backend_mac = no
  let read_mtu = no
  let read_frontend_configuration = no
  let write_frontend_configuration _ = no
  let enumerate = no
  let connect = no
  let disconnect_frontend = no
  let disconnect_backend = no
  let wait_until_backend_connected = no
  let read_backend = no
  let wait_frontend_ready = no
  let wait_frontend_not_connected = no
  let init_backend _ = no
  let description = "tests"
  let wait_for_frontend_closing = no
  let wait_for_backend_closing = no
end
