module publisher::diagnostic {
    struct Marker has key { value: u64 }

    public entry fun initialize(account: &signer) {
        move_to(account, Marker { value: 1 });
    }
}
