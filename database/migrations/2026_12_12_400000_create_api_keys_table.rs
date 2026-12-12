use laravel::db::AnyTransaction;

pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("api_keys", |table| {
            table.id();
            table.string("keyable_type").nullable();
            table.string("keyable_id").nullable();
            table.string("name").nullable();
            table.string("key").length(64).unique();
            table.timestamp("last_used_at").nullable();
            table.timestamp("created_at");
            table.timestamp("updated_at");
            table.timestamp("deleted_at").nullable();
            table.index(["keyable_type", "keyable_id"]);
        })
        .await
}
