// Created by skynet on 19/12/2026.

#include "Station.h"

#include "ApConnection.h"

Station::Station(std::weak_ptr<ApConnection> connection) : m_connection(std::move(connection))
{
}

Station::~Station() = default;

void Station::startTap() const
{
    const auto conn = m_connection.lock();
    if (!conn)        // lock failed: ApConnection already destroyed
        return;

    conn->enableTap();
}

void Station::stopTap() const
{
    const auto conn = m_connection.lock();
    if (!conn)        // lock failed: ApConnection already destroyed
        return;

    conn->disableTap();
}
