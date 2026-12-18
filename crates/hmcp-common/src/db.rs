use async_trait::async_trait;

use crate::types::*;

/// Semantic search database operations for ticket embeddings.
#[async_trait]
pub trait SemanticDb: Send + Sync + 'static {
    /// Create semantic search tables if they don't exist.
    async fn init_semantic_tables(&self) -> Result<(), String>;

    // --- Tickets ---

    async fn upsert_ticket(&self, meta: &TicketMeta) -> Result<(), String>;
    async fn delete_ticket(&self, ticket_id: i64) -> Result<(), String>;
    async fn get_ticket_content_hash(&self, ticket_id: i64) -> Result<Option<String>, String>;

    // --- Chunks + embeddings ---

    async fn insert_chunks(&self, ticket_id: i64, chunks: &[ChunkInsert]) -> Result<(), String>;
    async fn get_chunk_details(&self, chunk_ids: &[i64]) -> Result<Vec<ChunkDetail>, String>;

    // --- Job queue ---

    async fn create_embed_job(&self, scope: &str) -> Result<(i64, bool), String>;
    async fn claim_next_job(&self, worker_id: &str) -> Result<Option<EmbedJob>, String>;
    async fn expire_stale_jobs(&self, stale_secs: i64) -> Result<usize, String>;
    async fn recover_worker_jobs(&self, worker_id: &str) -> Result<usize, String>;
    async fn update_job_progress(&self, job_id: i64, done: i64, total: i64) -> Result<(), String>;
    async fn complete_job(&self, job_id: i64, error: Option<&str>) -> Result<(), String>;
    async fn get_latest_job(&self) -> Result<Option<EmbedJob>, String>;
    async fn get_stats(&self) -> Result<EmbedStats, String>;
    async fn list_jobs(&self, recent: usize) -> Result<Vec<EmbedJob>, String>;

    // --- Vector search ---

    async fn vector_search(
        &self,
        query_embedding: &[f32],
        limit: usize,
        threshold: f32,
    ) -> Result<Vec<SearchHit>, String>;

    async fn clear_all_embeddings(&self) -> Result<(), String>;
    async fn alter_embedding_dimension(&self, dims: usize) -> Result<(), String>;

    // --- Metadata key-value store ---

    async fn get_meta(&self, key: &str) -> Result<Option<String>, String>;
    async fn set_meta(&self, key: &str, value: &str) -> Result<(), String>;
}
