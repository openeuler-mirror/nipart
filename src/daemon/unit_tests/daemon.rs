// SPDX-License-Identifier: Apache-2.0

use nipart::{ErrorKind, NipartError};

use super::{NipartResumeNotifier, notify_resume_components};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ResumeCall {
    DnsCache,
    Plugins,
}

#[derive(Debug, Default)]
struct MockResumeNotifier {
    calls: Vec<ResumeCall>,
    dns_cache_error: bool,
}

impl NipartResumeNotifier for MockResumeNotifier {
    async fn notify_dns_cache_network_change(
        &mut self,
    ) -> Result<(), NipartError> {
        self.calls.push(ResumeCall::DnsCache);
        if self.dns_cache_error {
            return Err(NipartError::new(
                ErrorKind::DaemonFailure,
                "mock DNS cache notification failure".to_string(),
            ));
        }
        Ok(())
    }

    async fn notify_system_resume(&mut self) -> Result<(), NipartError> {
        self.calls.push(ResumeCall::Plugins);
        Ok(())
    }
}

#[tokio::test]
async fn test_system_resume_notifies_dns_cache_and_plugins() {
    let mut notifier = MockResumeNotifier::default();

    notify_resume_components(&mut notifier).await;

    assert_eq!(
        notifier.calls,
        vec![ResumeCall::DnsCache, ResumeCall::Plugins]
    );
}

#[tokio::test]
async fn test_dns_cache_failure_does_not_skip_plugins() {
    let mut notifier = MockResumeNotifier {
        dns_cache_error: true,
        ..Default::default()
    };

    notify_resume_components(&mut notifier).await;

    assert_eq!(
        notifier.calls,
        vec![ResumeCall::DnsCache, ResumeCall::Plugins]
    );
}
