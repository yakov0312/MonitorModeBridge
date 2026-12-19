// Created by skynet on 19/12/2026.

#pragma once

#include <memory>

class ApConnection;

// Public handle the user holds for one connection. Constructed from the
// ApConnection it fronts and exposes the whole user-facing API; the ApConnection
// stays sealed behind it. Lives in Manager's map (shared_ptr) so a lost handle
// can be retrieved by MAC.
class Station
{
public:
    explicit Station(std::weak_ptr<ApConnection> connection);
    ~Station();

    void startTap() const; // Note: those functions are temporary till we have more stuff to expose and then we will move to a more serius request structures that batch requests into configs
    void stopTap() const;

private:
    std::weak_ptr<ApConnection> m_connection;

};
