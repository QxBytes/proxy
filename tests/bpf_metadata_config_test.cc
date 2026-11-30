#include "gmock/gmock.h"
#include <gmock/gmock-actions.h>
#include <gmock/gmock-spec-builders.h>
#include <gtest/gtest.h>
#include <spdlog/common.h>

#include <cerrno>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <functional>
#include <list>
#include <memory>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include "envoy/api/api.h"
#include "envoy/common/exception.h"
#include "envoy/filesystem/watcher.h"
#include "envoy/init/target.h"
#include "envoy/init/watcher.h"
#include "envoy/network/address.h"
#include "envoy/network/socket.h"

#include "source/common/common/base_logger.h"
#include "source/common/common/logger.h"
#include "source/common/common/statusor.h"
#include "source/common/config/utility.h"
#include "source/common/init/watcher_impl.h"
#include "source/common/network/address_impl.h"
#include "source/common/network/connection_socket_impl.h"
#include "source/common/network/socket_impl.h"
#include "source/common/protobuf/message_validator_impl.h"
#include "source/common/router/string_accessor_impl.h"
#include "source/common/stats/isolated_store_impl.h"

#include "test/mocks/filesystem/mocks.h"
#include "test/mocks/network/connection.h"
#include "test/mocks/network/io_handle.h"
#include "test/mocks/network/mocks.h"
#include "test/mocks/server/listener_factory_context.h"
#include "test/mocks/server/server_factory_context.h"
#include "test/test_common/utility.h"

#include "absl/status/status.h"
#include "absl/strings/string_view.h"
#include "cilium/accesslog.h"
#include "cilium/api/bpf_metadata.pb.h"
#include "cilium/bpf_metadata.h"
#include "cilium/socket_option_netns.h"
#include "tests/bpf_metadata.h"
#include "tests/cilium_test_peer.h"

using testing::Mock;
using testing::NiceMock;
using testing::ReturnRef;

namespace Envoy {
namespace Cilium {
namespace {

TEST(NamespaceSocketCreationTest, UpstreamPoolsSeparateNamespacesAndMarks) {
  std::vector<uint8_t> first, same, other_namespace, other_mark, other_identity;
  NetnsSocketOption("/var/run/netns/one", 0x222, 123).hashKey(first);
  NetnsSocketOption("/var/run/netns/one", 0x222, 123).hashKey(same);
  NetnsSocketOption("/var/run/netns/two", 0x222, 123).hashKey(other_namespace);
  NetnsSocketOption("/var/run/netns/one", 0x333, 123).hashKey(other_mark);
  NetnsSocketOption("/var/run/netns/one", 0x222, 456).hashKey(other_identity);
  EXPECT_EQ(first, same);
  EXPECT_NE(first, other_namespace);
  EXPECT_NE(first, other_mark);
  EXPECT_NE(first, other_identity);
}

TEST(NamespaceSocketCreationTest, ListenerRequiresMatchingNamespaceAddress) {
  const NetnsSocketOption option("/var/run/netns/one", 0, 111, true);
  for (const auto& address : {
           std::make_shared<Network::Address::Ipv4Instance>("127.0.0.1", 15002),
           std::make_shared<Network::Address::Ipv4Instance>(
               "127.0.0.1", 15002, nullptr, "/var/run/netns/two"),
       }) {
    auto handle = option.createSocket(Network::Socket::Type::Stream, address);
    ASSERT_TRUE(handle.has_value());
    EXPECT_EQ(*handle, nullptr);
  }
}

// Test Cilium::BpfMetadata::Config filter config
// (NOT Cilium::BpfMetadata::TestConfig)

class MetadataConfigTest : public testing::Test {
protected:
  MetadataConfigTest() : api_(Api::createApiForTest()) {
    for (Logger::Logger& logger : Logger::Registry::loggers()) {
      logger.setLevel(spdlog::level::trace);
    }

    ON_CALL(context_.server_factory_context_, api()).WillByDefault(testing::ReturnRef(*api_));

    ON_CALL(context_.server_factory_context_.dispatcher_, createFilesystemWatcher_())
        .WillByDefault(Invoke([]() -> Filesystem::Watcher* {
          auto watcher = new Filesystem::MockWatcher();
          EXPECT_CALL(*watcher, addWatch(_, Filesystem::Watcher::Events::MovedTo, _))
              .WillOnce(Invoke([](absl::string_view, std::uint32_t,
                                  Filesystem::Watcher::OnChangedCb) { return absl::OkStatus(); }));
          Mock::AllowLeak(watcher);
          return watcher;
        }));
    ON_CALL(context_.init_manager_, add(_))
        .WillByDefault(Invoke([this](const Init::Target& target) {
          target_handles_.push_back(target.createHandle("test"));
        }));
    ON_CALL(context_.init_manager_, initialize(_))
        .WillByDefault(Invoke([this](const Init::Watcher& watcher) {
          for (auto& handle : target_handles_) {
            handle->initialize(watcher);
          }
        }));

    options_ = std::make_shared<std::vector<Network::Socket::OptionConstSharedPtr>>();
    ON_CALL(socket_, options()).WillByDefault(ReturnRef(options_));
    ON_CALL(socket_, addOption_(_))
        .WillByDefault(Invoke([this](const Network::Socket::OptionConstSharedPtr& option) {
          options_->emplace_back(std::move(option));
        }));
    ON_CALL(socket_, addOptions_(_))
        .WillByDefault(Invoke([this](const Network::Socket::OptionsSharedPtr& options) {
          Network::Socket::appendOptions(options_, options);
        }));
    ON_CALL(socket_, ioHandle()).WillByDefault(ReturnRef(io_handle_));
    ON_CALL(testing::Const(socket_), ioHandle()).WillByDefault(ReturnRef(io_handle_));

    // Set up the original destination address.
    // - for egress this the destination pod address
    // - for ingress this is the pod IP
    // - port is a "well-known" "service" port
    original_dst_address = std::make_shared<Network::Address::Ipv4Instance>("10.2.2.2", 80);
    EXPECT_TRUE(original_dst_address);
    EXPECT_NE(nullptr, original_dst_address->ip());
    const auto original_dst_address_status =
        StatusOr<Network::Address::InstanceConstSharedPtr>(original_dst_address);
    // Set up the default local address.
    // This is the "tproxy" address the listener is listening on:
    // - IP is localhost
    // - port is allocated from the ephemeral range
    local_address_ = std::make_shared<Network::Address::Ipv4Instance>("127.0.0.1", 23456);
    EXPECT_TRUE(local_address_);
    EXPECT_NE(nullptr, local_address_->ip());

    // Set up the remote address.
    // - for egress this the pod IP
    // - for ingress this is the original source address
    // - port is from the ephemeral range
    remote_address_ = std::make_shared<Network::Address::Ipv4Instance>("10.1.1.1", 41234);
    EXPECT_TRUE(remote_address_);
    EXPECT_NE(nullptr, remote_address_->ip());

    ON_CALL(io_handle_, localAddress()).WillByDefault(testing::Return(original_dst_address_status));
    EXPECT_EQ(&io_handle_, &socket_.ioHandle());
    const auto addr = THROW_OR_RETURN_VALUE(socket_.ioHandle().localAddress(),
                                            Network::Address::InstanceConstSharedPtr)
                          .get();
    EXPECT_NE(nullptr, addr);
  }
  ~MetadataConfigTest() override {
    hostmap.reset();
    npmap.reset();
  }

  void SetUp() override {
    // Set up default host map
    host_map_config = R"EOF(version_info: "1"
resources:
- "@type": type.googleapis.com/cilium.NetworkPolicyHosts
  policy: 111
  host_addresses: [ "10.1.1.1", "f00d::1:1:1" ]
- "@type": type.googleapis.com/cilium.NetworkPolicyHosts
  policy: 222
  host_addresses: [ "10.2.2.2", "f00d::2:2:2" ]
- "@type": type.googleapis.com/cilium.NetworkPolicyHosts
  policy: 1
  host_addresses: [ "127.0.0.0/8", "::1/128" ]
- "@type": type.googleapis.com/cilium.NetworkPolicyHosts
  policy: 8
  host_addresses: [ "10.1.1.42", "face::42" ]
- "@type": type.googleapis.com/cilium.NetworkPolicyHosts
  policy: 12345678
  host_addresses: [ "192.168.1.0/24" ]
)EOF";

    // Set up default policy
    policy_config = R"EOF(version_info: "1"
resources:
- "@type": type.googleapis.com/cilium.NetworkPolicy
  endpoint_ips:
  - '10.1.1.1'
  - 'face::1:1:1'
  endpoint_id: 2048
  egress_per_port_policies:
  - port: 80
    rules:
    - remote_policies: [ 222 ]
- "@type": type.googleapis.com/cilium.NetworkPolicy
  endpoint_ips:
  - '10.2.2.2'
  - 'face::2:2:2'
  endpoint_id: 4096
  ingress_per_port_policies:
  - port: 80
    rules:
    - remote_policies: [ 111 ]
- "@type": type.googleapis.com/cilium.NetworkPolicy
  endpoint_ips:
  - '10.1.1.42'
  - 'face::42'
  endpoint_id: 42
  ingress_per_port_policies:
  - port: 0
    rules:
    - remote_policies: [ 9999, 12345678 ]
  egress_per_port_policies:
  - port: 0
    rules:
    - remote_policies: [ 222, 9999, 12345678 ]
)EOF";
  }

  void initialize(const ::cilium::BpfMetadata& config, std::string extra_host_map_config = "",
                  std::string extra_policy_config = "") {
    socket_.connection_info_provider_ =
        std::make_shared<Network::ConnectionInfoSetterImpl>(local_address_, remote_address_);

    host_map_config += extra_host_map_config;
    policy_config += extra_policy_config;

    Cilium::TestHelper::initTestMaps(context_);

    Init::WatcherImpl watcher("metadata test", []() {});
    context_.initManager().initialize(watcher);

    if (config.use_nphds()) {
      // Keep the loaded file fixtures when Config attaches to the shared xDS maps.
      const auto& source = config.has_cilium_config_source() ? config.cilium_config_source()
                                                             : Cilium::CILIUM_XDS_API_CONFIG;
      CiliumTestPeer::setConfigSource(*hostmap, source);
      CiliumTestPeer::setConfigSource(*npmap, source);
    }

    config_ = std::make_shared<Cilium::BpfMetadata::Config>(config, context_);
    config_->hosts_ = hostmap;
    config_->npmap_ = npmap;
  }

  void TearDown() override {}

  Api::ApiPtr api_;
  Stats::IsolatedStoreImpl stats_;
  NiceMock<Server::Configuration::MockTransportSocketFactoryContext>
      transport_socket_factory_context_;
  NiceMock<Server::Configuration::MockListenerFactoryContext> context_;
  std::shared_ptr<Cilium::BpfMetadata::Config> config_;
  Network::Address::InstanceConstSharedPtr local_address_;
  Network::Address::InstanceConstSharedPtr remote_address_;
  NiceMock<Network::MockConnection> conn_;
  NiceMock<Network::MockConnectionSocket> socket_;
  NiceMock<Network::MockIoHandle> io_handle_;
  Network::Socket::OptionsSharedPtr options_;
  std::list<Init::TargetHandlePtr> target_handles_;
};

class NamespaceMetadataConfigTest : public MetadataConfigTest {
protected:
  NamespaceMetadataConfigTest() {
    ON_CALL(socket_, addressType()).WillByDefault(testing::Return(Network::Address::Type::Ip));
    ON_CALL(socket_, ipVersion()).WillByDefault(testing::Return(Network::Address::IpVersion::v4));
    // TPROXY has no NAT original-destination option; NAT tests explicitly override this.
    ON_CALL(socket_, getSocketOption(_, _, _, _))
        .WillByDefault(testing::Return(Api::SysCallIntResult{-1, ENOPROTOOPT}));
  }

  static ::cilium::BpfMetadata namespaceConfig(bool ingress = true) {
    ::cilium::BpfMetadata config;
    config.set_network_namespace("/var/run/netns/workload");
    config.set_workload_ip(ingress ? "10.2.2.2" : "10.1.1.1");
    config.set_workload_identity(ingress ? 222 : 111);
    config.set_upstream_socket_mark(0x222);
    config.set_listener_socket_mark(0);
    config.set_use_nphds(true);
    config.set_is_ingress(ingress);
    return config;
  }
};

TEST_F(MetadataConfigTest, NpdsConfigSupported) {
  ::cilium::BpfMetadata config{};
  config.mutable_cilium_config_source()->mutable_api_config_source()->set_api_type(
      envoy::config::core::v3::ApiConfigSource::GRPC);

  EXPECT_NO_THROW(initialize(config));
}

TEST_F(MetadataConfigTest, EmptyConfig) {
  ::cilium::BpfMetadata config{};

  EXPECT_NO_THROW(initialize(config));
}

TEST_F(NamespaceMetadataConfigTest, NamespaceConfigurationUsesDefaultListenerManager) {
  EXPECT_NO_THROW(initialize(namespaceConfig()));
}

TEST_F(NamespaceMetadataConfigTest, NamespaceRequiresCompleteExplicitConfiguration) {
  const std::vector<std::pair<std::string, std::function<void(::cilium::BpfMetadata&)>>> invalid = {
      {"relative path", [](auto& c) { c.set_network_namespace("workload"); }},
      {"embedded NUL", [](auto& c) { c.set_network_namespace(std::string("/netns\0bad", 10)); }},
      {"missing IP", [](auto& c) { c.clear_workload_ip(); }},
      {"invalid IP", [](auto& c) { c.set_workload_ip("not-an-ip"); }},
      {"missing identity", [](auto& c) { c.clear_workload_identity(); }},
      {"missing upstream mark", [](auto& c) { c.clear_upstream_socket_mark(); }},
      {"missing listener mark", [](auto& c) { c.clear_listener_socket_mark(); }},
      {"missing identity source", [](auto& c) { c.set_use_nphds(false); }},
      {"L7LB", [](auto& c) { c.set_is_l7lb(true); }},
      {"original source", [](auto& c) { c.set_use_original_source_address(true); }},
      {"IPv4 source", [](auto& c) { c.set_ipv4_source_address("127.0.0.1"); }},
      {"IPv6 source", [](auto& c) { c.set_ipv6_source_address("::1"); }},
  };
  for (const auto& test : invalid) {
    SCOPED_TRACE(test.first);
    auto config = namespaceConfig();
    test.second(config);
    EXPECT_THROW_WITH_MESSAGE(
        static_cast<void>(std::make_shared<Cilium::BpfMetadata::Config>(config, context_)),
        EnvoyException,
        "cilium.bpf_metadata: namespace mode requires an absolute namespace path, "
        "workload IP/identity, explicit socket marks and an identity/policy "
        "source; L7LB and configured source binding are not supported");
  }
}

TEST_F(MetadataConfigTest, NamespaceOptionsCannotAffectHostMode) {
  ::cilium::BpfMetadata config{};
  config.set_upstream_socket_mark(0x222);
  EXPECT_THROW_WITH_MESSAGE(
      initialize(config), EnvoyException,
      "cilium.bpf_metadata: workload configuration requires network_namespace");
}

TEST_F(NamespaceMetadataConfigTest, NamespaceIngressPreservesPolicyMetadataAndExplicitMark) {
  const auto config = namespaceConfig();
  initialize(config);

  auto metadata = config_->extractSocketMetadata(socket_);
  ASSERT_TRUE(metadata);
  EXPECT_EQ(metadata->pod_ip_, "10.2.2.2");
  EXPECT_EQ(metadata->source_identity_, 111);
  EXPECT_EQ(metadata->mark_, 0x222);
  EXPECT_EQ(metadata->port_, 80);
  EXPECT_EQ(metadata->original_dest_address_, original_dst_address);
  const auto policy = metadata->buildCiliumPolicyFilterState();
  EXPECT_TRUE(policy->ingress_);
  EXPECT_EQ(policy->getPolicy().getEndpointID(), 4096);
}

TEST_F(NamespaceMetadataConfigTest, NamespaceEgressUsesEndpointIdentityAndResolvesRemotePolicy) {
  const auto config = namespaceConfig(false);
  host_map_config = R"EOF(version_info: "1"
resources:
- "@type": type.googleapis.com/cilium.NetworkPolicyHosts
  policy: 222
  host_addresses: [ "10.2.2.2" ]
)EOF";
  initialize(config);

  auto metadata = config_->extractSocketMetadata(socket_);
  ASSERT_TRUE(metadata);
  EXPECT_EQ(metadata->pod_ip_, "10.1.1.1");
  EXPECT_EQ(metadata->source_identity_, 111);
  EXPECT_EQ(metadata->mark_, 0x222);
  EXPECT_EQ(metadata->port_, 80);
  EXPECT_EQ(config_->resolvePolicyId(original_dst_address->ip()), 222);
  const auto policy = metadata->buildCiliumPolicyFilterState();
  EXPECT_FALSE(policy->ingress_);
  EXPECT_EQ(policy->getPolicy().getEndpointID(), 2048);
}

TEST_F(NamespaceMetadataConfigTest,
       NamespaceEgressRestoresNatOriginalDestinationBeforePolicyLookup) {
  const auto config = namespaceConfig(false);
  initialize(config);

  ON_CALL(io_handle_, localAddress())
      .WillByDefault(testing::Return(StatusOr<Network::Address::InstanceConstSharedPtr>(
          std::make_shared<Network::Address::Ipv4Instance>("10.1.1.1", 15002))));
  const auto option = ENVOY_SOCKET_SO_ORIGINAL_DST;
  EXPECT_CALL(socket_, getSocketOption(option.level(), option.option(), _, _))
      .WillOnce(Invoke([](int, int, void* value, socklen_t* length) {
        memcpy(value, original_dst_address->sockAddr(), original_dst_address->sockAddrLen());
        *length = original_dst_address->sockAddrLen();
        return Api::SysCallIntResult{0, 0};
      }));

  auto metadata = config_->extractSocketMetadata(socket_);
  ASSERT_TRUE(metadata);
  EXPECT_EQ(metadata->pod_ip_, "10.1.1.1");
  EXPECT_EQ(metadata->port_, 80);
  EXPECT_EQ(*metadata->original_dest_address_, *original_dst_address);
  EXPECT_EQ(config_->resolvePolicyId(metadata->original_dest_address_->ip()), 222);
  metadata->configureOriginalDstAddress(socket_);
  EXPECT_EQ(*socket_.connectionInfoProvider().localAddress(), *original_dst_address);
  EXPECT_TRUE(socket_.connectionInfoProvider().localAddressRestored());
}

TEST_F(NamespaceMetadataConfigTest, NamespaceRejectsUnknownPeerInsteadOfDefaultingToWorld) {
  const auto config = namespaceConfig();
  remote_address_ = std::make_shared<Network::Address::Ipv4Instance>("203.0.113.1", 12345);
  initialize(config);
  EXPECT_FALSE(config_->extractSocketMetadata(socket_));

  NiceMock<Network::MockListenerFilterCallbacks> callbacks;
  ON_CALL(callbacks, socket()).WillByDefault(ReturnRef(socket_));
  EXPECT_CALL(socket_, close()).Times(1);
  BpfMetadata::Instance filter(config_);
  EXPECT_EQ(filter.onAccept(callbacks), Network::FilterStatus::StopIteration);
  EXPECT_TRUE(options_->empty());
  EXPECT_EQ(callbacks.filterState().getDataReadOnly<Router::StringAccessorImpl>(
                "envoy.network.upstream_bind_override.network_namespace"),
            nullptr);
  EXPECT_EQ(callbacks.filterState().getDataReadOnly<CiliumPolicyFilterState>(
                CiliumPolicyFilterState::key()),
            nullptr);
}

TEST_F(NamespaceMetadataConfigTest, NamespaceRejectsUnknownEgressDestination) {
  auto config = namespaceConfig(false);
  host_map_config = R"EOF(version_info: "1"
resources:
- "@type": type.googleapis.com/cilium.NetworkPolicyHosts
  policy: 111
  host_addresses: [ "10.1.1.1" ]
)EOF";
  initialize(config);
  EXPECT_EQ(config_->resolvePolicyId(original_dst_address->ip()), 0);
  EXPECT_FALSE(config_->extractSocketMetadata(socket_));
}

TEST_F(NamespaceMetadataConfigTest, NamespaceRejectsMismatchedLocalEndpoint) {
  auto config = namespaceConfig();
  config.set_workload_ip("10.2.2.3");
  initialize(config);
  EXPECT_FALSE(config_->extractSocketMetadata(socket_));
}

TEST_F(NamespaceMetadataConfigTest, NamespaceRejectsMismatchedEgressEndpoint) {
  auto config = namespaceConfig(false);
  config.set_workload_ip("10.1.1.2");
  initialize(config);
  EXPECT_FALSE(config_->extractSocketMetadata(socket_));
}

TEST_F(MetadataConfigTest, InvalidL7lbConfig) {
  ::cilium::BpfMetadata config{};
  config.set_is_ingress(true);
  config.set_is_l7lb(true);

  EXPECT_THROW_WITH_MESSAGE(initialize(config), EnvoyException,
                            "cilium.bpf_metadata: is_l7lb may not be set with is_ingress");
}

TEST_F(MetadataConfigTest, InvalidIngressIpv4Address) {
  ::cilium::BpfMetadata config{};
  config.set_ipv4_source_address("invalid");

  EXPECT_THROW_WITH_MESSAGE(
      initialize(config), EnvoyException,
      "cilium.bpf_metadata: ipv4_source_address is not an IPv4 address: invalid");
}

TEST_F(MetadataConfigTest, InvalidIngressIpv6Address) {
  ::cilium::BpfMetadata config{};
  config.set_ipv6_source_address("invalid");

  EXPECT_THROW_WITH_MESSAGE(
      initialize(config), EnvoyException,
      "cilium.bpf_metadata: ipv6_source_address is not an IPv6 address: invalid");
}

TEST_F(MetadataConfigTest, EastWestL7LbConfig) {
  ::cilium::BpfMetadata config{};
  config.set_use_original_source_address(true);
  config.set_is_l7lb(true);
  config.set_ipv4_source_address("127.0.0.1");
  config.set_ipv6_source_address("::1");

  EXPECT_NO_THROW(initialize(config));
}

TEST_F(MetadataConfigTest, NorthSouthL7LbConfig) {
  ::cilium::BpfMetadata config{};
  config.set_is_l7lb(true);
  config.set_ipv4_source_address("127.0.0.1");
  config.set_ipv6_source_address("::1");

  EXPECT_NO_THROW(initialize(config));
}

// LEGACY N/S without policy enforcement
TEST_F(MetadataConfigTest, NorthSouthL7LbMetadata) {
  // Use external remote address
  remote_address_ = std::make_shared<Network::Address::Ipv4Instance>("192.168.1.1", 12345);

  ::cilium::BpfMetadata config{};
  config.set_is_l7lb(true);
  config.set_ipv4_source_address("10.1.1.42");
  config.set_ipv6_source_address("face::42");

  EXPECT_NO_THROW(initialize(config));

  auto socket_metadata = config_->extractSocketMetadata(socket_);
  EXPECT_TRUE(socket_metadata);

  auto policy_fs = socket_metadata->buildCiliumPolicyFilterState();
  EXPECT_NE(nullptr, policy_fs);

  EXPECT_EQ(8, policy_fs->source_identity_);
  EXPECT_EQ(false, policy_fs->ingress_);
  EXPECT_EQ(true, policy_fs->is_l7lb_);
  EXPECT_EQ(80, policy_fs->port_);
  EXPECT_EQ("", policy_fs->pod_ip_);
  EXPECT_EQ("", policy_fs->ingress_policy_name_);
  EXPECT_EQ(0, policy_fs->ingress_source_identity_);

  auto source_addresses_socket_option = socket_metadata->buildSourceAddressSocketOption(-1);
  EXPECT_NE(nullptr, source_addresses_socket_option);
  EXPECT_EQ(-1, source_addresses_socket_option->linger_time_);

  EXPECT_EQ(nullptr, source_addresses_socket_option->original_source_address_);
  EXPECT_EQ("10.1.1.42:0", source_addresses_socket_option->ipv4_source_address_->asString());
  EXPECT_EQ("[face::42]:0", source_addresses_socket_option->ipv6_source_address_->asString());

  auto cilium_mark_socket_option = socket_metadata->buildCiliumMarkSocketOption();
  EXPECT_NE(nullptr, cilium_mark_socket_option);

  // Check that Ingress security ID is used in the socket mark
  EXPECT_TRUE((cilium_mark_socket_option->mark_ & 0xffff) == 0x0B00 &&
              (cilium_mark_socket_option->mark_ >> 16) == 8);
}

TEST_F(MetadataConfigTest, NorthSouthL7LbMetadataMixedSourceAndDestinationFamily) {
  // Use external IPv6 remote address, as seen after a TCP load-balancer forwards
  // an IPv6 client address via PROXY protocol to an IPv4-only node path.
  remote_address_ =
      std::make_shared<Network::Address::Ipv6Instance>("2003:fa:c701:ff01::10f6", 12345);

  ::cilium::BpfMetadata config{};
  config.set_is_l7lb(true);
  config.set_ipv4_source_address("10.1.1.42");

  EXPECT_NO_THROW(initialize(config));

  auto socket_metadata = config_->extractSocketMetadata(socket_);
  EXPECT_TRUE(socket_metadata);

  auto policy_fs = socket_metadata->buildCiliumPolicyFilterState();
  EXPECT_NE(nullptr, policy_fs);

  EXPECT_EQ(8, policy_fs->source_identity_);
  EXPECT_EQ(false, policy_fs->ingress_);
  EXPECT_EQ(true, policy_fs->is_l7lb_);
  EXPECT_EQ(80, policy_fs->port_);
  EXPECT_EQ("", policy_fs->pod_ip_);
  EXPECT_EQ("", policy_fs->ingress_policy_name_);
  EXPECT_EQ(0, policy_fs->ingress_source_identity_);

  auto source_addresses_socket_option = socket_metadata->buildSourceAddressSocketOption(-1);
  EXPECT_NE(nullptr, source_addresses_socket_option);
  EXPECT_EQ(-1, source_addresses_socket_option->linger_time_);

  EXPECT_EQ(nullptr, source_addresses_socket_option->original_source_address_);
  EXPECT_EQ("10.1.1.42:0", source_addresses_socket_option->ipv4_source_address_->asString());
  EXPECT_EQ(nullptr, source_addresses_socket_option->ipv6_source_address_);

  auto cilium_mark_socket_option = socket_metadata->buildCiliumMarkSocketOption();
  EXPECT_NE(nullptr, cilium_mark_socket_option);

  // Check that Ingress security ID is used in the socket mark.
  EXPECT_TRUE((cilium_mark_socket_option->mark_ & 0xffff) == 0x0B00 &&
              (cilium_mark_socket_option->mark_ >> 16) == 8);
}

TEST_F(MetadataConfigTest, NorthSouthL7LbIngressEnforcedMetadata) {
  // Use external remote address
  remote_address_ = std::make_shared<Network::Address::Ipv4Instance>("192.168.1.1", 12345);

  ::cilium::BpfMetadata config{};
  config.set_is_l7lb(true);
  config.set_ipv4_source_address("10.1.1.42");
  config.set_ipv6_source_address("face::42");
  config.set_enforce_policy_on_l7lb(true);
  EXPECT_NO_THROW(initialize(config));

  auto socket_metadata = config_->extractSocketMetadata(socket_);
  EXPECT_TRUE(socket_metadata);

  auto policy_fs = socket_metadata->buildCiliumPolicyFilterState();
  EXPECT_NE(nullptr, policy_fs);

  EXPECT_EQ(8, policy_fs->source_identity_);
  EXPECT_EQ(false, policy_fs->ingress_);
  EXPECT_EQ(true, policy_fs->is_l7lb_);
  EXPECT_EQ(80, policy_fs->port_);
  EXPECT_EQ("", policy_fs->pod_ip_);
  EXPECT_EQ("10.1.1.42", policy_fs->ingress_policy_name_);
  EXPECT_EQ(12345678, policy_fs->ingress_source_identity_);

  AccessLog::Entry log_entry;
  log_entry.entry_.set_policy_name("pod");

  // Expect policy accepts security ID 12345678 on ingress on port 80
  std::string l7_proto;
  EXPECT_TRUE(policy_fs->enforceNetworkPolicy(conn_, 12345678, 80, "", l7_proto, log_entry));
  EXPECT_EQ("", l7_proto);
  EXPECT_NE("pod", log_entry.entry_.policy_name());

  auto source_addresses_socket_option = socket_metadata->buildSourceAddressSocketOption(-1);
  EXPECT_NE(nullptr, source_addresses_socket_option);
  EXPECT_EQ(-1, source_addresses_socket_option->linger_time_);

  EXPECT_EQ(nullptr, source_addresses_socket_option->original_source_address_);
  EXPECT_EQ("10.1.1.42:0", source_addresses_socket_option->ipv4_source_address_->asString());
  EXPECT_EQ("[face::42]:0", source_addresses_socket_option->ipv6_source_address_->asString());

  auto cilium_mark_socket_option = socket_metadata->buildCiliumMarkSocketOption();
  EXPECT_NE(nullptr, cilium_mark_socket_option);

  // Check that Ingress security ID is used in the socket mark
  EXPECT_TRUE((cilium_mark_socket_option->mark_ & 0xffff) == 0x0B00 &&
              (cilium_mark_socket_option->mark_ >> 16) == 8);
}

TEST_F(MetadataConfigTest, NorthSouthL7LbPodAndIngressEnforcedMetadata) {
  // Use external remote address
  remote_address_ = std::make_shared<Network::Address::Ipv4Instance>("192.168.1.1", 12345);

  ::cilium::BpfMetadata config{};
  config.set_is_l7lb(true);
  config.set_ipv4_source_address("10.1.1.42");
  config.set_ipv6_source_address("face::42");
  config.set_enforce_policy_on_l7lb(true);

  std::string extra_host_map_config = R"EOF(- "@type": type.googleapis.com/cilium.NetworkPolicyHosts
  policy: 9999
  host_addresses: [ "192.168.1.1" ]
)EOF";

  std::string extra_policy_config = R"EOF(- "@type": type.googleapis.com/cilium.NetworkPolicy
  endpoint_ips:
  - '192.168.1.1'
  - 'face:192:168:1:1'
  endpoint_id: 3000
  egress_per_port_policies:
  - port: 80
    rules:
    - remote_policies: [ 222, 333 ]
)EOF";

  EXPECT_NO_THROW(initialize(config, extra_host_map_config, extra_policy_config));

  auto socket_metadata = config_->extractSocketMetadata(socket_);
  EXPECT_TRUE(socket_metadata);

  auto policy_fs = socket_metadata->buildCiliumPolicyFilterState();
  EXPECT_NE(nullptr, policy_fs);

  EXPECT_EQ(8, policy_fs->source_identity_);
  EXPECT_EQ(false, policy_fs->ingress_);
  EXPECT_EQ(true, policy_fs->is_l7lb_);
  EXPECT_EQ(80, policy_fs->port_);
  EXPECT_EQ("192.168.1.1", policy_fs->pod_ip_);
  EXPECT_EQ("10.1.1.42", policy_fs->ingress_policy_name_);
  EXPECT_EQ(9999, policy_fs->ingress_source_identity_);

  AccessLog::Entry log_entry;
  log_entry.entry_.set_policy_name("pod");

  // Expect pod policy denies security ID 12345678 on port 80 (only 222 allowed)
  std::string l7_proto;
  EXPECT_FALSE(policy_fs->enforceNetworkPolicy(conn_, 12345678, 80, "", l7_proto, log_entry));
  EXPECT_EQ("", l7_proto);
  EXPECT_EQ("pod", log_entry.entry_.policy_name());

  // Expect pod policy allows egress to security ID 222 on port 80
  // Ingress policy allows ingress from 9999 (pod's security ID)
  // Ingress policy allows 222 egress
  EXPECT_TRUE(policy_fs->enforceNetworkPolicy(conn_, 222, 80, "", l7_proto, log_entry));
  EXPECT_EQ("", l7_proto);
  EXPECT_NE("pod", log_entry.entry_.policy_name());

  // Expect pod policy allows egress to security ID 333 on port 80
  // Ingress policy allows ingress from 9999
  // Ingress policy denies 333 egress
  EXPECT_FALSE(policy_fs->enforceNetworkPolicy(conn_, 333, 80, "", l7_proto, log_entry));
  EXPECT_EQ("", l7_proto);
  EXPECT_NE("pod", log_entry.entry_.policy_name());

  auto source_addresses_socket_option = socket_metadata->buildSourceAddressSocketOption(-1);
  EXPECT_NE(nullptr, source_addresses_socket_option);
  EXPECT_EQ(-1, source_addresses_socket_option->linger_time_);

  EXPECT_EQ(nullptr, source_addresses_socket_option->original_source_address_);
  EXPECT_EQ("10.1.1.42:0", source_addresses_socket_option->ipv4_source_address_->asString());
  EXPECT_EQ("[face::42]:0", source_addresses_socket_option->ipv6_source_address_->asString());

  auto cilium_mark_socket_option = socket_metadata->buildCiliumMarkSocketOption();
  EXPECT_NE(nullptr, cilium_mark_socket_option);

  // Check that Ingress security ID is used in the socket mark
  EXPECT_TRUE((cilium_mark_socket_option->mark_ & 0xffff) == 0x0B00 &&
              (cilium_mark_socket_option->mark_ >> 16) == 8);
}

TEST_F(MetadataConfigTest, NorthSouthL7LbIngressEnforcedCIDRMetadata) {
  // Use external remote address
  remote_address_ = std::make_shared<Network::Address::Ipv4Instance>("192.168.2.1", 12345);

  ::cilium::BpfMetadata config{};
  config.set_is_l7lb(true);
  config.set_ipv4_source_address("10.1.1.42");
  config.set_ipv6_source_address("face::42");
  config.set_enforce_policy_on_l7lb(true);
  EXPECT_NO_THROW(initialize(config));

  auto socket_metadata = config_->extractSocketMetadata(socket_);
  EXPECT_TRUE(socket_metadata);

  auto policy_fs = socket_metadata->buildCiliumPolicyFilterState();
  EXPECT_NE(nullptr, policy_fs);

  EXPECT_EQ(8, policy_fs->source_identity_);
  EXPECT_EQ(false, policy_fs->ingress_);
  EXPECT_EQ(true, policy_fs->is_l7lb_);
  EXPECT_EQ(80, policy_fs->port_);
  EXPECT_EQ("", policy_fs->pod_ip_);
  EXPECT_EQ("10.1.1.42", policy_fs->ingress_policy_name_);
  EXPECT_EQ(2, policy_fs->ingress_source_identity_);

  AccessLog::Entry log_entry;
  log_entry.entry_.set_policy_name("pod");

  // Expect policy does not accept security ID 2 on port 80
  std::string l7_proto;
  EXPECT_FALSE(policy_fs->enforceNetworkPolicy(conn_, 2, 80, "", l7_proto, log_entry));
  EXPECT_EQ("", l7_proto);
  EXPECT_NE("pod", log_entry.entry_.policy_name());

  auto source_addresses_socket_option = socket_metadata->buildSourceAddressSocketOption(-1);
  EXPECT_NE(nullptr, source_addresses_socket_option);
  EXPECT_EQ(-1, source_addresses_socket_option->linger_time_);

  EXPECT_EQ(nullptr, source_addresses_socket_option->original_source_address_);
  EXPECT_EQ("10.1.1.42:0", source_addresses_socket_option->ipv4_source_address_->asString());
  EXPECT_EQ("[face::42]:0", source_addresses_socket_option->ipv6_source_address_->asString());

  auto cilium_mark_socket_option = socket_metadata->buildCiliumMarkSocketOption();
  EXPECT_NE(nullptr, cilium_mark_socket_option);

  // Check that Ingress security ID is used in the socket mark
  EXPECT_TRUE((cilium_mark_socket_option->mark_ & 0xffff) == 0x0B00 &&
              (cilium_mark_socket_option->mark_ >> 16) == 8);
}

// Use external remote address, but config says to use original source address
TEST_F(MetadataConfigTest, ExternalUseOriginalSourceL7LbMetadata) {
  remote_address_ = std::make_shared<Network::Address::Ipv4Instance>("192.168.1.1", 12345);

  ::cilium::BpfMetadata config{};
  config.set_is_l7lb(true);
  config.set_use_original_source_address(true);
  config.set_ipv4_source_address("10.1.1.42");
  config.set_ipv6_source_address("face::42");

  EXPECT_NO_THROW(initialize(config));

  auto socket_metadata = config_->extractSocketMetadata(socket_);
  EXPECT_FALSE(socket_metadata);
}

TEST_F(MetadataConfigTest, EastWestL7LbMetadata) {
  ::cilium::BpfMetadata config{};
  config.set_use_original_source_address(true);
  config.set_is_l7lb(true);
  config.set_ipv4_source_address("10.1.1.42");
  config.set_ipv6_source_address("face::42");

  EXPECT_NO_THROW(initialize(config));

  auto socket_metadata = config_->extractSocketMetadata(socket_);
  EXPECT_TRUE(socket_metadata);

  auto policy_fs = socket_metadata->buildCiliumPolicyFilterState();
  EXPECT_NE(nullptr, policy_fs);

  EXPECT_EQ(111, policy_fs->source_identity_);
  EXPECT_EQ(false, policy_fs->ingress_);
  EXPECT_EQ(true, policy_fs->is_l7lb_);
  EXPECT_EQ(80, policy_fs->port_);
  EXPECT_EQ("10.1.1.1", policy_fs->pod_ip_);
  EXPECT_EQ("", policy_fs->ingress_policy_name_);

  // test with 1 second SO_LINGER option
  auto source_addresses_socket_option = socket_metadata->buildSourceAddressSocketOption(1);
  EXPECT_NE(nullptr, source_addresses_socket_option);
  EXPECT_EQ(1, source_addresses_socket_option->linger_time_);

  EXPECT_EQ("10.1.1.1:41234", source_addresses_socket_option->original_source_address_->asString());
  EXPECT_EQ("10.1.1.1:41234", source_addresses_socket_option->ipv4_source_address_->asString());
  EXPECT_EQ("[face::1:1:1]:41234",
            source_addresses_socket_option->ipv6_source_address_->asString());

  auto cilium_mark_socket_option = socket_metadata->buildCiliumMarkSocketOption();
  EXPECT_NE(nullptr, cilium_mark_socket_option);

  // Check that Endpoint's ID is used in the socket mark
  EXPECT_TRUE((cilium_mark_socket_option->mark_ & 0xffff) == 0x0900 &&
              (cilium_mark_socket_option->mark_ >> 16) == 2048);
}

// When original source is not configured to be used, east/west traffic takes the north/south path
// but retains local pod's IP as the "policy name" it found.
TEST_F(MetadataConfigTest, EastWestL7LbMetadataNoOriginalSource) {
  ::cilium::BpfMetadata config{};
  config.set_is_l7lb(true);
  config.set_ipv4_source_address("10.1.1.42");
  config.set_ipv6_source_address("face::42");

  EXPECT_NO_THROW(initialize(config));

  auto socket_metadata = config_->extractSocketMetadata(socket_);
  EXPECT_TRUE(socket_metadata);

  auto policy_fs = socket_metadata->buildCiliumPolicyFilterState();
  EXPECT_NE(nullptr, policy_fs);

  EXPECT_EQ(8, policy_fs->source_identity_);
  EXPECT_EQ(false, policy_fs->ingress_);
  EXPECT_EQ(true, policy_fs->is_l7lb_);
  EXPECT_EQ(80, policy_fs->port_);
  EXPECT_EQ("10.1.1.1", policy_fs->pod_ip_);
  EXPECT_EQ("", policy_fs->ingress_policy_name_);
  EXPECT_EQ(0, policy_fs->ingress_source_identity_);

  auto source_addresses_socket_option = socket_metadata->buildSourceAddressSocketOption(-1);
  EXPECT_NE(nullptr, source_addresses_socket_option);
  EXPECT_EQ(-1, source_addresses_socket_option->linger_time_);

  EXPECT_EQ(nullptr, source_addresses_socket_option->original_source_address_);
  EXPECT_EQ("10.1.1.42:0", source_addresses_socket_option->ipv4_source_address_->asString());
  EXPECT_EQ("[face::42]:0", source_addresses_socket_option->ipv6_source_address_->asString());

  auto cilium_mark_socket_option = socket_metadata->buildCiliumMarkSocketOption();
  EXPECT_NE(nullptr, cilium_mark_socket_option);

  // Check that Ingress ID is used in the socket mark
  EXPECT_TRUE((cilium_mark_socket_option->mark_ & 0xffff) == 0x0B00 &&
              (cilium_mark_socket_option->mark_ >> 16) == 8);
}

TEST_F(MetadataConfigTest, ProxyLibNotConfigured) {
  ::cilium::BpfMetadata config{};

  EXPECT_NO_THROW(initialize(config));

  auto socket_metadata = config_->extractSocketMetadata(socket_);
  EXPECT_TRUE(socket_metadata);

  EXPECT_CALL(socket_, setRequestedApplicationProtocols(_)).Times(0);

  socket_metadata->configureProxyLibApplicationProtocol(socket_);
}

TEST_F(MetadataConfigTest, ProxyLibConfigured) {
  ::cilium::BpfMetadata config{};

  EXPECT_NO_THROW(initialize(config));

  auto socket_metadata = config_->extractSocketMetadata(socket_);
  EXPECT_TRUE(socket_metadata);

  // set proxylib proto manually
  socket_metadata->proxylib_l7_proto_ = "r2d2";

  std::vector<std::string> protocols = {"h2c"};
  EXPECT_CALL(socket_, requestedApplicationProtocols).WillOnce(testing::ReturnRef(protocols));

  // proxylib protocol should be appended to the list of existing requested application protocols
  const auto protos = std::vector<absl::string_view>{"h2c", "r2d2"};
  EXPECT_CALL(socket_, setRequestedApplicationProtocols(protos));

  socket_metadata->configureProxyLibApplicationProtocol(socket_);
}

TEST_F(MetadataConfigTest, RestoreLocalAddress) {
  ::cilium::BpfMetadata config{};

  EXPECT_NO_THROW(initialize(config));

  auto socket_metadata = config_->extractSocketMetadata(socket_);
  EXPECT_TRUE(socket_metadata);

  EXPECT_NE(socket_.connectionInfoProvider().localAddress(), original_dst_address);
  EXPECT_FALSE(socket_.connectionInfoProvider().localAddressRestored());

  socket_metadata->configureOriginalDstAddress(socket_);

  EXPECT_EQ(socket_.connectionInfoProvider().localAddress(), original_dst_address);
  EXPECT_TRUE(socket_.connectionInfoProvider().localAddressRestored());
}

TEST_F(NamespaceMetadataConfigTest, NamespaceTproxyMarksUnchangedOriginalDestinationRestored) {
  auto config = namespaceConfig();
  config.set_upstream_socket_mark(0x400);
  local_address_ = original_dst_address;
  initialize(config);

  ASSERT_EQ(*socket_.connectionInfoProvider().localAddress(), *original_dst_address);
  ASSERT_FALSE(socket_.connectionInfoProvider().localAddressRestored());
  NiceMock<Network::MockListenerFilterCallbacks> callbacks;
  ON_CALL(callbacks, socket()).WillByDefault(ReturnRef(socket_));
  EXPECT_CALL(socket_, setRequestedApplicationProtocols(
                           testing::ElementsAre("cilium-inpod-tcp")));
  BpfMetadata::Instance filter(config_);
  EXPECT_EQ(filter.onAccept(callbacks), Network::FilterStatus::Continue);
  EXPECT_EQ(*socket_.connectionInfoProvider().localAddress(), *original_dst_address);
  EXPECT_TRUE(socket_.connectionInfoProvider().localAddressRestored());
  const auto* policy_state = callbacks.filterState().getDataReadOnly<CiliumPolicyFilterState>(
      CiliumPolicyFilterState::key());
  ASSERT_NE(policy_state, nullptr);
  EXPECT_EQ(policy_state->source_identity_, 111);
  EXPECT_EQ(policy_state->pod_ip_, "10.2.2.2");
  EXPECT_EQ(policy_state->port_, 80);
  EXPECT_TRUE(policy_state->ingress_);
  EXPECT_TRUE(policy_state->inpod_tcp_);
  size_t namespace_options = 0;
  for (const auto& option : *options_) {
    if (dynamic_cast<const NetnsSocketOption*>(option.get()) != nullptr) {
      ++namespace_options;
    }
    EXPECT_EQ(dynamic_cast<const CiliumMarkSocketOption*>(option.get()), nullptr);
  }
  EXPECT_EQ(namespace_options, 1);
  EXPECT_EQ(callbacks.filterState().getDataReadOnly<Router::StringAccessorImpl>(
                "envoy.network.upstream_bind_override.network_namespace"),
            nullptr);
}

TEST_F(MetadataConfigTest, LegacyEqualDestinationIsNotMarkedRestored) {
  ::cilium::BpfMetadata config{};
  local_address_ = original_dst_address;
  initialize(config);

  NiceMock<Network::MockListenerFilterCallbacks> callbacks;
  ON_CALL(callbacks, socket()).WillByDefault(ReturnRef(socket_));
  EXPECT_CALL(socket_, setRequestedApplicationProtocols(_)).Times(0);
  BpfMetadata::Instance filter(config_);
  EXPECT_EQ(filter.onAccept(callbacks), Network::FilterStatus::Continue);
  EXPECT_EQ(*socket_.connectionInfoProvider().localAddress(), *original_dst_address);
  EXPECT_FALSE(socket_.connectionInfoProvider().localAddressRestored());
}

TEST_F(NamespaceMetadataConfigTest, PolicySelectsHttpNotRawTcp) {
  policy_config = R"EOF(version_info: "1"
resources:
- "@type": type.googleapis.com/cilium.NetworkPolicy
  endpoint_ips: [ "10.2.2.2" ]
  endpoint_id: 4096
  ingress_per_port_policies:
  - port: 80
    rules:
    - remote_policies: [ 111 ]
      http_rules:
        http_rules: [ {} ]
)EOF";
  initialize(namespaceConfig());
  NiceMock<Network::MockListenerFilterCallbacks> callbacks;
  ON_CALL(callbacks, socket()).WillByDefault(ReturnRef(socket_));
  EXPECT_CALL(socket_, setRequestedApplicationProtocols(
                           testing::ElementsAre("cilium-inpod-http")));
  BpfMetadata::Instance filter(config_);
  EXPECT_EQ(filter.onAccept(callbacks), Network::FilterStatus::Continue);
  const auto* state = callbacks.filterState().getDataReadOnly<CiliumPolicyFilterState>(
      CiliumPolicyFilterState::key());
  ASSERT_NE(state, nullptr);
  EXPECT_FALSE(state->inpod_tcp_);
}

TEST_F(NamespaceMetadataConfigTest, MissingPolicyCannotSelectRawTcp) {
  policy_config = "version_info: \"1\"\nresources: []\n";
  initialize(namespaceConfig());
  NiceMock<Network::MockListenerFilterCallbacks> callbacks;
  ON_CALL(callbacks, socket()).WillByDefault(ReturnRef(socket_));
  EXPECT_CALL(socket_, close()).Times(1);
  EXPECT_CALL(socket_, setRequestedApplicationProtocols(_)).Times(0);
  BpfMetadata::Instance filter(config_);
  EXPECT_EQ(filter.onAccept(callbacks), Network::FilterStatus::StopIteration);
}

} // namespace
} // namespace Cilium
} // namespace Envoy
