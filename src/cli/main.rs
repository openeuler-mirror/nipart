// SPDX-License-Identifier: Apache-2.0

mod apply;
mod brief;
mod diff;
mod edit;
mod error;
mod iface_action;
mod merge;
mod show;
mod state;
mod wait_online;
mod wifi;

use nipart::{ErrorKind, NipartClient};

pub(crate) use self::error::CliError;
use self::{
    apply::CommandApply,
    brief::CommandBrief,
    diff::CommandDiff,
    edit::CommandEdit,
    iface_action::{CommandDown, CommandUp},
    merge::CommandMerge,
    show::CommandShow,
    wait_online::CommandWaitOnline,
    wifi::CommandWifi,
};

const RC_FAIL: i32 = 1;
// The error code used by /usr/bin/timeout
const RC_TIMEOUT: i32 = 124;

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), CliError> {
    let mut cli_cmd = clap::Command::new("npt")
        .about("nipart CLI")
        .arg(
            clap::Arg::new("IFNAME_OR_PROFILE")
                .index(1)
                .help("Show brief info of specific interface or profile only"),
        )
        .arg(
            clap::Arg::new("quiet")
                .short('q')
                .action(clap::ArgAction::SetTrue)
                .help("Disable logging")
                .global(true),
        )
        .arg(
            clap::Arg::new("verbose")
                .short('v')
                .action(clap::ArgAction::Count)
                .help("Increase verbose level")
                .global(true),
        )
        .subcommand(clap::Command::new("ping").about("Check daemon connection"))
        .subcommand(CommandBrief::new_cmd())
        .subcommand(CommandShow::new_cmd())
        .subcommand(CommandEdit::new_cmd())
        .subcommand(CommandApply::new_cmd())
        .subcommand(CommandWifi::new_cmd())
        .subcommand(CommandDiff::new_cmd())
        .subcommand(CommandWaitOnline::new_cmd())
        .subcommand(CommandMerge::new_cmd())
        .subcommand(CommandUp::new_cmd())
        .subcommand(CommandDown::new_cmd());

    let matches = cli_cmd.get_matches_mut();

    let (log_groups, log_level) = match matches.get_count("verbose") {
        0 => (vec!["nipart"], log::LevelFilter::Info),
        1 => (vec!["nipart"], log::LevelFilter::Debug),
        2 => (vec!["nipart"], log::LevelFilter::Trace),
        3 => (vec!["nipart"], log::LevelFilter::Trace),
        _ => (vec![""], log::LevelFilter::Trace),
    };

    if !matches.get_flag("quiet") {
        let mut log_builder = env_logger::Builder::new();
        if log_groups.is_empty() {
            log_builder.filter(None, log_level);
        } else {
            for log_group in log_groups {
                log_builder.filter(Some(log_group), log_level);
            }
        }
        log_builder.init();
    }

    log::info!("npt version: {}", clap::crate_version!());

    if let Err(e) = call_subcommand(&matches).await {
        eprintln!("{e}");
        if e.nipart_error.as_ref().map(|e| e.kind) == Some(ErrorKind::Timeout) {
            std::process::exit(RC_TIMEOUT);
        } else {
            std::process::exit(RC_FAIL);
        }
    }

    Ok(())
}

async fn call_subcommand(matches: &clap::ArgMatches) -> Result<(), CliError> {
    if matches.subcommand_matches("ping").is_some() {
        let mut cli = NipartClient::new().await?;
        println!("{}", cli.ping().await?);
        Ok(())
    } else if let Some(matches) = matches.subcommand_matches(CommandBrief::CMD)
    {
        CommandBrief::handle(matches).await?;
        Ok(())
    } else if let Some(matches) = matches.subcommand_matches(CommandShow::CMD) {
        CommandShow::handle(matches).await?;
        Ok(())
    } else if let Some(matches) = matches.subcommand_matches(CommandEdit::CMD) {
        CommandEdit::handle(matches).await?;
        Ok(())
    } else if let Some(matches) = matches.subcommand_matches(CommandApply::CMD)
    {
        CommandApply::handle(matches).await?;
        Ok(())
    } else if let Some(matches) = matches.subcommand_matches(CommandMerge::CMD)
    {
        CommandMerge::handle(matches).await?;
        Ok(())
    } else if let Some(matches) = matches.subcommand_matches(CommandWifi::CMD) {
        CommandWifi::handle(matches).await?;
        Ok(())
    } else if let Some(matches) = matches.subcommand_matches(CommandDiff::CMD) {
        CommandDiff::handle(matches).await?;
        Ok(())
    } else if let Some(matches) = matches.subcommand_matches(CommandUp::CMD) {
        CommandUp::handle(matches).await?;
        Ok(())
    } else if let Some(matches) = matches.subcommand_matches(CommandDown::CMD) {
        CommandDown::handle(matches).await?;
        Ok(())
    } else if matches.subcommand_matches(CommandWaitOnline::CMD).is_some() {
        CommandWaitOnline::handle().await?;
        Ok(())
    } else {
        brief::handle(
            false,
            matches
                .get_one::<String>("IFNAME_OR_PROFILE")
                .map(String::as_str),
        )
        .await
    }
}
