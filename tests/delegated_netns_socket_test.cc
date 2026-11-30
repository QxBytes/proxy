#include "source/common/listener_manager/listener_manager_impl.h"
#include "source/common/network/address_impl.h"
#include "source/common/network/connection_impl.h"
#include "source/common/network/connection_socket_impl.h"
#include "source/common/network/raw_buffer_socket.h"

#include "test/mocks/network/connection.h"
#include "test/mocks/server/instance.h"
#include "test/test_common/utility.h"

#include "cilium/socket_option_netns.h"

#include "gtest/gtest.h"

namespace Envoy {
namespace Cilium {
namespace {

class InjectedSocketOption : public NetnsSocketOption {
public:
  explicit InjectedSocketOption(Network::IoHandlePtr handle)
      : NetnsSocketOption("/unused", 0), handle_(std::move(handle)) {}

  std::optional<Network::IoHandlePtr>
  createSocket(Network::Socket::Type,
               const Network::Address::InstanceConstSharedPtr&) const override {
    return std::move(handle_);
  }

private:
  mutable Network::IoHandlePtr handle_;
};

TEST(DelegatedSocketTest, ListenerRejectsMissingOrMismatchedNamespaceBeforeCallingHelper) {
  const NetnsSocketOption option("/workload", 0, 111, true);
  for (const auto& path : {"", "/other-workload"}) {
    auto result = option.createSocket(
        Network::Socket::Type::Stream,
        std::make_shared<Network::Address::Ipv4Instance>("127.0.0.1", uint32_t{0}, nullptr,
                                                       path));
    ASSERT_TRUE(result.has_value());
    EXPECT_EQ(result->get(), nullptr);
  }
}

TEST(DelegatedSocketTest, RejectsDatagramWithoutFallingBack) {
  const NetnsSocketOption option("/workload", 0);
  auto result = option.createSocket(
      Network::Socket::Type::Datagram,
      std::make_shared<Network::Address::Ipv4Instance>("127.0.0.1", 18080));
  ASSERT_TRUE(result.has_value());
  EXPECT_EQ(result->get(), nullptr);
}

TEST(DelegatedSocketTest, UpstreamAdoptsHandleBeforeConnectionConstruction) {
  const auto address = std::make_shared<Network::Address::Ipv4Instance>("127.0.0.1", 18080);
  auto handle = Network::ioHandleForAddr(Network::Socket::Type::Stream, address, {});
  const auto* expected = handle.get();
  auto options = std::make_shared<Network::Socket::Options>();
  options->push_back(std::make_shared<InjectedSocketOption>(std::move(handle)));
  Network::ClientSocketImpl socket(address, options);
  EXPECT_EQ(&socket.ioHandle(), expected);
}

TEST(DelegatedSocketTest, FailedUpstreamCreationDoesNotFallBackToHost) {
  auto options = std::make_shared<Network::Socket::Options>();
  options->push_back(std::make_shared<InjectedSocketOption>(nullptr));
  Network::ClientSocketImpl socket(
      std::make_shared<Network::Address::Ipv4Instance>("127.0.0.1", 18080), options);
  EXPECT_FALSE(socket.isOpen());
}

TEST(DelegatedSocketTest, FailedUpstreamConnectReportsCloseWithoutHostFallback) {
  auto api = Api::createApiForTest();
  auto dispatcher = api->allocateDispatcher("delegated-socket-test");
  auto options = std::make_shared<Network::Socket::Options>();
  options->push_back(std::make_shared<InjectedSocketOption>(nullptr));
  Network::ClientConnectionPtr connection;
  EXPECT_LOG_CONTAINS(
      "error", "Client socket failure",
      connection = dispatcher->createClientConnection(
          std::make_shared<Network::Address::Ipv4Instance>("127.0.0.1", 18080), nullptr,
          std::make_unique<Network::RawBufferSocket>(), options, nullptr));
  testing::NiceMock<Network::MockConnectionCallbacks> callbacks;
  connection->addConnectionCallbacks(callbacks);
  EXPECT_CALL(callbacks, onEvent(Network::ConnectionEvent::LocalClose));
  connection->noDelay(true);
  connection->connect();
  dispatcher->run(Event::Dispatcher::RunType::NonBlock);
  EXPECT_EQ(connection->state(), Network::Connection::State::Closed);
}

TEST(DelegatedSocketTest, ListenerDelegatesBeforeNativeNamespaceEntry) {
  testing::NiceMock<Server::MockInstance> server;
  Server::ProdListenerComponentFactory factory(server);
  const auto address = std::make_shared<Network::Address::Ipv4Instance>(
      "127.0.0.1", uint32_t{0}, nullptr, "/nonexistent/delegated-netns");
  auto handle = Network::ioHandleForAddr(
      Network::Socket::Type::Stream,
      std::make_shared<Network::Address::Ipv4Instance>("127.0.0.1", uint32_t{0}), {});
  const auto* expected = handle.get();
  auto options = std::make_shared<Network::Socket::Options>();
  options->push_back(std::make_shared<InjectedSocketOption>(std::move(handle)));
  auto result = factory.createListenSocket(
      address, Network::Socket::Type::Stream, options,
      Server::ListenerComponentFactory::BindType::NoReusePort, {}, 0);
  ASSERT_TRUE(result.ok()) << result.status();
  EXPECT_EQ(&(*result)->ioHandle(), expected);
  EXPECT_TRUE((*result)->isOpen());
}

TEST(DelegatedSocketTest, ListenerCreationFailureDoesNotEnterNativeNamespace) {
  testing::NiceMock<Server::MockInstance> server;
  Server::ProdListenerComponentFactory factory(server);
  auto options = std::make_shared<Network::Socket::Options>();
  options->push_back(std::make_shared<InjectedSocketOption>(nullptr));
  auto result = factory.createListenSocket(
      std::make_shared<Network::Address::Ipv4Instance>(
          "127.0.0.1", uint32_t{0}, nullptr, "/nonexistent/delegated-netns"),
      Network::Socket::Type::Stream, options,
      Server::ListenerComponentFactory::BindType::NoReusePort, {}, 0);
  ASSERT_FALSE(result.ok());
  EXPECT_EQ(result.status().message(), "delegated listen socket creation failed");
}

} // namespace
} // namespace Cilium
} // namespace Envoy
