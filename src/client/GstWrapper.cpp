// SPDX-FileCopyrightText: 2025 Linus Jahn <lnj@kaidan.im>
//
// SPDX-License-Identifier: LGPL-2.1-or-later

#include "GstWrapper.h"

#include <gst/gst.h>
#include <sstream>
#include <stdexcept>

#include <QStringList>

namespace QXmpp::Private {

bool checkGstFeature(QLatin1String name)
{
    if (auto *gstFeature = gst_registry_lookup_feature(gst_registry_get(), name.latin1())) {
        gst_object_unref(gstFeature);
        return true;
    }
    return false;
}

GCharPtr getCharProperty(gpointer object, QLatin1String propertyName)
{
    GCharPtr value;
    g_object_get(object, propertyName.data(), value.reassignRef(), nullptr);
    return std::move(value);
}

int getIntProperty(gpointer object, QLatin1String propertyName, int defaultValue)
{
    int value = defaultValue;
    g_object_get(object, propertyName.data(), &value, nullptr);
    return value;
}

GstElement *createElement(const QString &description)
{
    const auto parts = description.split(u' ');
    auto *element = gst_element_factory_make(parts.first().toUtf8().constData(), nullptr);
    if (!element) {
        return nullptr;
    }
    for (const auto &property : parts.sliced(1)) {
        const auto name = property.section(u'=', 0, 0).toUtf8();
        const auto value = property.section(u'=', 1).toUtf8();
        if (g_object_class_find_property(G_OBJECT_GET_CLASS(element), name.constData())) {
            gst_util_set_object_arg(G_OBJECT(element), name.constData(), value.constData());
        }
    }
    return element;
}

GstElement *createBin(const QString &description)
{
    auto *bin = gst_bin_new(nullptr);
    GstElement *previous = nullptr;
    for (const auto &elementDescription : description.split(QStringLiteral(" ! "))) {
        auto *element = createElement(elementDescription);
        if (!element || !gst_bin_add(GST_BIN(bin), element) || (previous && !gst_element_link(previous, element))) {
            gst_object_unref(bin);
            return nullptr;
        }
        previous = element;
    }

    for (auto [name, direction] : { std::pair { "sink", GST_PAD_SINK }, std::pair { "src", GST_PAD_SRC } }) {
        if (GstPadPtr pad = gst_bin_find_unlinked_pad(GST_BIN(bin), direction)) {
            gst_element_add_pad(bin, gst_ghost_pad_new(name, pad));
        }
    }
    return bin;
}

bool isElementAvailable(const QString &description)
{
    return GstElementFactoryPtr(gst_element_factory_find(description.section(u' ', 0, 0).toUtf8().constData()));
}

void linkPads(GstPad *srcPad, GstPad *sinkPad)
{
    auto result = gst_pad_link(srcPad, sinkPad);
    if (result == GST_PAD_LINK_NOFORMAT) {
        auto caps = GstCapsPtr(gst_pad_query_caps(srcPad, nullptr));
        g_print(" src pad caps: %s\n", gst_caps_to_string(caps));

        caps = gst_pad_query_caps(sinkPad, nullptr);
        g_print(" sink pad caps: %s\n", gst_caps_to_string(caps));
    }
    if (result != GST_PAD_LINK_OK) {
        std::ostringstream oss;
        oss << "gst pad link error (" << gst_pad_get_name(srcPad) << " -> " << gst_pad_get_name(sinkPad) << "): " << gst_pad_link_get_name(result);
        throw std::runtime_error(oss.str());
    }
}

void onFirstCaps(GstPad *pad, std::function<void(GstCaps *)> function)
{
    using Function = std::function<void(GstCaps *)>;

    gst_pad_add_probe(
        pad,
        GST_PAD_PROBE_TYPE_EVENT_DOWNSTREAM,
        [](GstPad *, GstPadProbeInfo *info, gpointer data) {
            auto *event = GST_PAD_PROBE_INFO_EVENT(info);
            if (GST_EVENT_TYPE(event) != GST_EVENT_CAPS) {
                return GST_PAD_PROBE_OK;
            }
            GstCaps *caps = nullptr;
            gst_event_parse_caps(event, &caps);
            (*static_cast<Function *>(data))(caps);
            return GST_PAD_PROBE_REMOVE;
        },
        new Function(std::move(function)),
        [](gpointer data) { delete static_cast<Function *>(data); });
}

}  // namespace QXmpp::Private
