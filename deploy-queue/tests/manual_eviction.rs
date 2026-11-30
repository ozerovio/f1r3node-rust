use std::path::Path;

use crypto::rust::private_key::PrivateKey;
use crypto::rust::signatures::secp256k1::Secp256k1;
use crypto::rust::signatures::signed::Signed;
use deploy_queue::engine::{Command, Engine, EngineHandle, EvictionOutcome, COMMAND_BUFFER};
use deploy_queue::error::IntakeError;
use deploy_queue::events::NodeEvent;
use deploy_queue::node::{ChainSnapshot, NodeHttp, ShardValues};
use deploy_queue::store::QueueStore;
use models::rust::casper::protocol::casper_message::DeployData;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

async fn start_queue(dir: &Path) -> (EngineHandle, mpsc::Sender<Command>, JoinHandle<()>) {
    let store = QueueStore::open(dir).unwrap();
    let node = NodeHttp::new("http://127.0.0.1:0").unwrap();
    let (commands, receiver) = mpsc::channel(COMMAND_BUFFER);
    let engine = Engine::new(store, node, commands.clone()).unwrap();
    let task = tokio::spawn(async move { engine.run(receiver).await.unwrap() });
    commands
        .send(Command::Connected(ChainSnapshot {
            tip: 10,
            lfb: 9,
            shard: ShardValues {
                shard_id: "root".into(),
                min_phlo_price: 1.into(),
                deploy_lifespan: 50,
                max_user_deploys_per_block: 4,
                max_parent_depth: 25,
                max_phlo_limit: 20_000_000,
            },
        }))
        .await
        .unwrap();
    (EngineHandle::new(commands.clone()), commands, task)
}

fn deploy(seed: u8) -> Signed<DeployData> {
    Signed::create(
        DeployData {
            term: "Nil".into(),
            phlo_price: 1.into(),
            phlo_limit: 100_000,
            time_stamp: i64::from(seed),
            valid_after_block_number: 20,
            shard_id: "root".into(),
            expiration_timestamp: None,
            parameters: Vec::new(),
        },
        Box::new(Secp256k1),
        PrivateKey::from_bytes(&[seed; 32]),
    )
    .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_operator_can_find_and_remove_an_unsent_deploy_durably() {
    let dir = tempfile::tempdir().unwrap();
    let deploy = deploy(1);
    let (queue, _, task) = start_queue(dir.path()).await;
    let sig = queue.intake(deploy.clone()).await.unwrap();
    let listed = queue.pending_for_operator(10, None).await.unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].deploy_id, hex::encode(&sig));
    assert!(queue.snapshot().await.unwrap().payload_bytes > 0);
    let mut watch = queue.watch(vec![sig.clone()]).await.unwrap().updates;

    let result = queue
        .evict(sig.clone(), "operator test".into())
        .await
        .unwrap();
    assert_eq!(result, EvictionOutcome::Removed);
    assert!(queue
        .pending_for_operator(10, None)
        .await
        .unwrap()
        .is_empty());
    assert_eq!(queue.snapshot().await.unwrap().payload_bytes, 0);
    assert!(watch.try_recv().unwrap().view.is_none());
    task.abort();
    let _ = task.await;

    let store = QueueStore::open(dir.path()).unwrap();
    assert_eq!(store.payload(&sig).unwrap(), None);
    drop(store);
    let (reopened, _, task) = start_queue(dir.path()).await;
    assert_eq!(reopened.intake(deploy).await, Err(IntakeError::Evicted));
    assert_eq!(
        reopened
            .evict(sig, "duplicate request".into())
            .await
            .unwrap(),
        EvictionOutcome::Removed
    );
    task.abort();
    let _ = task.await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn attempted_and_included_deploys_have_distinct_removal_outcomes() {
    let dir = tempfile::tempdir().unwrap();
    let (queue, commands, task) = start_queue(dir.path()).await;
    let attempted = queue.intake(deploy(2)).await.unwrap();
    let included = queue.intake(deploy(3)).await.unwrap();
    let first = queue.pending_for_operator(1, None).await.unwrap();
    let next = queue
        .pending_for_operator(1, Some(first[0].sequence))
        .await
        .unwrap();
    assert_eq!(first[0].deploy_id, hex::encode(&attempted));
    assert_eq!(next[0].deploy_id, hex::encode(&included));

    commands
        .send(Command::Node(NodeEvent::Block {
            number: 21,
            hash: "ab".into(),
            deploys: vec![hex::encode(&included)],
            creator: "peer".into(),
        }))
        .await
        .unwrap();
    assert_eq!(
        queue
            .evict(included.clone(), "operator test".into())
            .await
            .unwrap(),
        EvictionOutcome::AlreadyIncluded
    );
    assert_eq!(
        queue
            .evict(attempted.clone(), "operator test".into())
            .await
            .unwrap(),
        EvictionOutcome::RetriesStopped
    );
    assert!(queue.status(attempted).await.unwrap().is_none());
    assert_eq!(
        queue
            .status(included)
            .await
            .unwrap()
            .unwrap()
            .latest_block_hash,
        Some(vec![0xab])
    );
    task.abort();
    let _ = task.await;
}
