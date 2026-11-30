#include "cilium/socket_option_netns.h"

#include <netinet/in.h>
#include <sys/socket.h>

#include "source/common/common/logger.h"
#include "source/common/network/io_socket_handle_impl.h"

#include "cilium/privileged_service_client.h"

namespace Envoy {
namespace Cilium {

std::optional<Network::IoHandlePtr>
NetnsSocketOption::createSocket(Network::Socket::Type type,
                               const Network::Address::InstanceConstSharedPtr& address) const {
  if (type != Network::Socket::Type::Stream || address->ip() == nullptr) {
    ENVOY_LOG_MISC(error, "Namespace socket requires a TCP/IP address");
    return Network::IoHandlePtr{};
  }
  if ((listener_ && address->networkNamespace() != std::make_optional(path_)) ||
      (address->networkNamespace().has_value() && *address->networkNamespace() != path_)) {
    ENVOY_LOG_MISC(error, "Namespace socket address must match {}", path_);
    return Network::IoHandlePtr{};
  }
  const int domain =
      address->ip()->version() == Network::Address::IpVersion::v4 ? AF_INET : AF_INET6;
  const auto result = PrivilegedService::Singleton::get().socketInNamespace(path_, domain, mark_);
  if (result.return_value_ == -1) {
    ENVOY_LOG_MISC(error, "Failed creating socket in namespace {}: errno {}", path_, result.errno_);
    return Network::IoHandlePtr{};
  }
  const bool v6only = domain == AF_INET6 && address->ip()->ipv6()->v6only();
  auto handle = std::make_unique<Network::IoSocketHandleImpl>(result.return_value_, v6only, domain);
  if (domain == AF_INET6) {
    const int value = v6only;
    if (handle->setOption(IPPROTO_IPV6, IPV6_V6ONLY, &value, sizeof(value)).return_value_ == -1) {
      ENVOY_LOG_MISC(error, "Failed setting IPV6_V6ONLY on delegated namespace socket");
      return Network::IoHandlePtr{};
    }
  }
  ENVOY_LOG_MISC(debug, "Created delegated namespace socket {} in {} with mark {:x}",
                result.return_value_, path_, mark_);
  return Network::IoHandlePtr(std::move(handle));
}

void NetnsSocketOption::hashKey(std::vector<uint8_t>& key) const {
  const uint32_t length = path_.size();
  for (const auto value : {length, mark_, identity_}) {
    const auto* bytes = reinterpret_cast<const uint8_t*>(&value);
    key.insert(key.end(), bytes, bytes + sizeof(value));
  }
  key.insert(key.end(), path_.begin(), path_.end());
}

} // namespace Cilium
} // namespace Envoy
