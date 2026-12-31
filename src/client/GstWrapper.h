// SPDX-FileCopyrightText: 2025 Linus Jahn <lnj@kaidan.im>
//
// SPDX-License-Identifier: LGPL-2.1-or-later

#ifndef GSTWRAPPER_H
#define GSTWRAPPER_H

// clang-format off
// Qt includes need to come before gst includes
// otherwise they interfere and cause errors on MSVC
#include <QLatin1String>
#include <QString>
#include <gst/gst.h>
// clang-format on
#include <functional>
#include <memory>

namespace QXmpp::Private {

template<typename T, typename DeleterType, void(destruct)(DeleterType *)>
class CustomUniquePtr
{
    T *m_ptr = nullptr;

public:
    CustomUniquePtr(T *ptr = nullptr) : m_ptr(ptr) { }
    CustomUniquePtr(CustomUniquePtr &&other) : m_ptr(other.m_ptr) { other.m_ptr = nullptr; }
    CustomUniquePtr(const CustomUniquePtr &) = delete;
    ~CustomUniquePtr()
    {
        if (m_ptr) {
            destruct(m_ptr);
        }
    }
    CustomUniquePtr &operator=(const CustomUniquePtr &) = delete;
    CustomUniquePtr &operator=(CustomUniquePtr &&other)
    {
        reset(other.m_ptr);
        other.m_ptr = nullptr;
        return *this;
    };
    CustomUniquePtr &operator=(T *ptr)
    {
        reset(ptr);
        return *this;
    }
    operator T *() const { return m_ptr; }
    operator bool() const { return m_ptr != nullptr; }
    T *operator->() const { return m_ptr; }
    T *get() const { return m_ptr; }
    T **reassignRef()
    {
        reset();
        return &m_ptr;
    }
    void reset(T *ptr = nullptr)
    {
        if (m_ptr) {
            destruct(m_ptr);
        }
        m_ptr = ptr;
    }

    // gobject properties
    CustomUniquePtr<gchar, void, g_free> getCharProperty(QLatin1String name) { return getCharProperty(m_ptr, name); };
    int getIntProperty(QLatin1String name) { return getIntProperty(m_ptr, name); }
};

using GstElementPtr = CustomUniquePtr<GstElement, void, gst_object_unref>;
using GstElementFactoryPtr = CustomUniquePtr<GstElementFactory, void, gst_object_unref>;
using GstPadPtr = CustomUniquePtr<GstPad, void, gst_object_unref>;
using GstSamplePtr = CustomUniquePtr<GstSample, GstSample, gst_sample_unref>;
using GstBufferPtr = CustomUniquePtr<GstBuffer, GstBuffer, gst_buffer_unref>;
using GstCapsPtr = CustomUniquePtr<GstCaps, GstCaps, gst_caps_unref>;
using GstBusPtr = CustomUniquePtr<GstBus, void, gst_object_unref>;
using GstMessagePtr = CustomUniquePtr<GstMessage, GstMessage, gst_message_unref>;
using GCharPtr = CustomUniquePtr<gchar, void, g_free>;

enum class GstDtlsConnectionState {
    New,
    Closed,
    Failed,
    Connecting,
    Connected,
};

bool checkGstFeature(QLatin1String feature);
GCharPtr getCharProperty(gpointer object, QLatin1String propertyName);
int getIntProperty(gpointer, QLatin1String propertyName, int defaultValue = -1);
// Creates an element from a description like "x264enc tune=zerolatency bitrate=512". Unlike with
// gst_parse_launch(), properties that do not exist are ignored. Which ones are available depends on the
// version of GStreamer and for hardware encoders also on the device and its driver.
GstElement *createElement(const QString &description);
// Creates a bin with linked elements from a description like "h264parse ! avdec_h264". The unlinked pads
// at both ends are available as "sink" and "src" of the bin. See also createElement().
GstElement *createBin(const QString &description);
bool isElementAvailable(const QString &description);
void linkPads(GstPad *srcPad, GstPad *sinkPad);
// Calls the function once, as soon as the caps of the stream are known. They are passed on afterwards.
void onFirstCaps(GstPad *pad, std::function<void(GstCaps *)> function);

}  // namespace QXmpp::Private

#endif
