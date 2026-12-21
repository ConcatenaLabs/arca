use clap;
use log::info;

use bark::Wallet;
use bark_json as json;

use bark_cli::util::output_json;


#[derive(clap::Subcommand)]
pub enum ActionCommand {
	/// List the wallet's pending actions: offboards, sends, receives and boards
	///
	/// Shows for each one whether it can be cancelled and, if not, why.
	#[command()]
	List,
	/// Cancel a pending action that will not complete
	///
	/// Only offboards can be cancelled, and only while every VTXO they hold is
	/// still the wallet's own: the VTXOs the offboard holds become spendable
	/// again and its movement is recorded as canceled. An offboard whose split
	/// or forfeit signatures may be with the server, or whose tx the server may
	/// have signed, or that was broadcast, is refused.
	#[command()]
	Cancel {
		/// The id of the action, as `bark action list` and the log show it
		id: String,
	},
}

pub async fn execute_action_command(
	cmd: ActionCommand,
	wallet: &Wallet,
) -> anyhow::Result<()> {
	match cmd {
		ActionCommand::List => {
			let actions = wallet.pending_wallet_actions().await?.iter()
				.map(json::cli::PendingWalletAction::from)
				.collect::<Vec<_>>();
			output_json(&actions);
		},
		ActionCommand::Cancel { id } => {
			wallet.cancel_wallet_action(&id).await?;
			info!("Action {} canceled", id);
		},
	}

	Ok(())
}
