
  (** Appended for the unit tests: both ends of a vif, in-process. *)
  val test_front :
    ?send_gso:bool -> ?peer_takes_csum_blank:bool ->
    vif_id:int -> backend_id:int -> mac:Macaddr.t -> mtu:int -> peer_accepts_gso_v4:bool -> unit -> t Lwt.t

  val test_rings : t -> (int32 * int32) * string
  (** What a frontend writes in xenstore for its backend: its transmit and
      receive rings' grants and its event channel's port. *)

  val test_back :
    ?peer_takes_csum_blank:bool -> ?accepts_gso_v4:bool ->
    domid:int -> device_id:int -> frontend_mac:Macaddr.t -> mac:Macaddr.t -> mtu:int -> front:t ->
    peer_accepts_gso_v4:bool -> unit -> t Lwt.t

  val test_back_rings :
    ?peer_takes_csum_blank:bool -> ?accepts_gso_v4:bool ->
    domid:int -> device_id:int -> frontend_mac:Macaddr.t -> mac:Macaddr.t -> mtu:int ->
    tx_ring_ref:int32 -> rx_ring_ref:int32 -> event_channel:string -> peer_accepts_gso_v4:bool -> unit -> t Lwt.t
  (** A backend for a frontend the test plays: its granted ring pages and
      its event channel port. *)

  val test_rx_write_raw : ?stray:bool -> t -> (string * string) list -> bool
  (** A backend writes one frame's receive slots as recorded (see
      netif_tail.ml): the bytes of each slot, the id of a data slot set to
      its request's, and each data slot's page bytes. Pushed once; false if
      too few requests are posted.
      With [stray], in answers whose ids nobody gave. *)

  val test_takes_blank : no_csum_offload:bool -> ipv6_csum_offload:bool -> bool
  (** Whether a peer that wrote these features is sent blank checksums. *)

  val test_rx_sring : t -> Cstruct.t
  (** The receive ring's shared page. *)

  val test_tx_sring : t -> Cstruct.t
  (** The transmit ring's shared page. *)

  val test_post_receive : t -> unit Lwt.t
  (** One refill (a frontend) or banking (a backend) of the receive ring,
      as the listen loop does after every wake-up. *)

  val test_drain : (unit -> 'a) -> 'a
  (** [test_drain f] runs [f ()] as a listen loop's drain runs its
      callbacks: backend writes wait in the copy batch until it ends. *)

  val test_close : t -> unit
  (** Marks the device closed, as a teardown does first. *)

  val test_rx_pages : t -> int
  (** A frontend's receive pages, free or posted to its backend. *)

  val test_rx_holds : t -> int -> bool
  (** Whether a frontend still holds the page of receive request [id]. *)

  val test_rx_response : t -> id:int -> offset:int -> flags:int -> status:int -> unit
  (** A backend writes, pushes and notifies a receive response of its own
      making. *)

  val test_next_rx_request : t -> int
  (** Takes the next receive request a backend has, and gives its id. *)

  val test_closed : t -> bool

  val test_overrun_rx : t -> int -> unit
  (** [test_overrun_rx front k] moves the frontend's receive request
      producer [k] slots ahead without notifying. *)

  val test_notify : t -> unit
  (** An event to the peer. *)

  val test_teardown_switch : t -> Lwt_switch.t
  (** The switch a broken ring turns off, as create_backend_device's. *)

  val test_broken_vif : domid:int -> device_id:int -> bool
  (** Whether that vif is to be served again only once its frontend has
      left Connected. *)
end
