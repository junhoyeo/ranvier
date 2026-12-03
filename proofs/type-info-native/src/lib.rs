pub mod natives {
    include!("upstream/status.rs");

    pub mod transaction_context {
        use better_any::{Tid, TidAble};
        use move_vm_runtime::native_extensions::SessionListener;
        pub mod user {
            include!("upstream/user_transaction_context.rs");
        }
        use user::UserTransactionContext;
        include!("upstream/transaction_context.rs");
    }

    pub mod type_info {
        include!("upstream/type_info.rs");

        #[cfg(test)]
        #[test]
        fn aptos_coin_matches_the_native_conversion_table_key() {
            use move_core_types::value::{MoveStructLayout, MoveTypeLayout};
            use move_vm_types::value_serde::ValueSerDeContext;
            let tag = "0x1::aptos_coin::AptosCoin".parse().unwrap();
            let value = type_of_internal(&tag).unwrap().pop().unwrap();
            let bytes = MoveTypeLayout::Vector(Box::new(MoveTypeLayout::U8));
            let layout = MoveTypeLayout::Struct(MoveStructLayout::new(vec![
                MoveTypeLayout::Address,
                bytes.clone(),
                bytes,
            ]));
            let serialized = ValueSerDeContext::new(None)
                .serialize(&value, &layout)
                .unwrap()
                .unwrap();
            assert_eq!(
                &serialized,
                include_bytes!("../fixture/aptos-coin-row-key.bcs")
            );
        }
    }
}

pub use natives::{transaction_context::NativeTransactionContext, type_info};
