
  (** Appended for the unit tests: both ends of a vif, in-process. *)
  val test_front :
    vif_id:int -> backend_id:int -> mac:Macaddr.t -> mtu:int -> peer_accepts_gso_v4:bool -> t Lwt.t

  val test_back :
    domid:int -> device_id:int -> frontend_mac:Macaddr.t -> mac:Macaddr.t -> mtu:int -> front:t ->
    peer_accepts_gso_v4:bool -> t Lwt.t
end
