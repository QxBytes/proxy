#pragma once

#include <string>

#include "envoy/network/socket.h"

namespace Envoy {
namespace Cilium {

class NetnsSocketOption : public Network::Socket::Option {
public:
  NetnsSocketOption(std::string path, uint32_t mark, uint32_t identity = 0, bool listener = false)
      : path_(std::move(path)), mark_(mark), identity_(identity), listener_(listener) {}

  std::optional<Network::IoHandlePtr>
  createSocket(Network::Socket::Type type,
               const Network::Address::InstanceConstSharedPtr& address) const override;
  bool setOption(Network::Socket&,
                 envoy::config::core::v3::SocketOption::SocketState) const override {
    return true;
  }
  void hashKey(std::vector<uint8_t>& key) const override;
  bool isSupported() const override { return true; }
  std::optional<Details>
  getOptionDetails(const Network::Socket&,
                   envoy::config::core::v3::SocketOption::SocketState) const override {
    return std::nullopt;
  }

private:
  const std::string path_;
  const uint32_t mark_;
  const uint32_t identity_;
  const bool listener_;
};

} // namespace Cilium
} // namespace Envoy
