#
# Copyright (c) 2015-2020 Thierry Florac <tflorac AT ulthar.net>
# All Rights Reserved.
#
# This software is subject to the provisions of the Zope Public License,
# Version 2.1 (ZPL).  A copy of the ZPL should accompany this distribution.
# THIS SOFTWARE IS PROVIDED "AS IS" AND ANY AND ALL EXPRESS OR IMPLIED
# WARRANTIES ARE DISCLAIMED, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
# WARRANTIES OF TITLE, MERCHANTABILITY, AGAINST INFRINGEMENT, AND FITNESS
# FOR A PARTICULAR PURPOSE.
#

"""PyAMS_auth_oauth.zmi.interfaces module

This modules declares interfaces which are provided by PyAMS_auth_oauth components.
"""

from zope.interface import Interface

from pyams_table.interfaces import ITable
from pyams_viewlet.interfaces import IViewletManager

__docformat__ = 'restructuredtext'


class IOauthConfigurationMenu(IViewletManager):
    """OAuth configuration menu marker interface"""


class IOAuthProvidersTable(ITable):
    """OAuth providers table marker interface"""


class IOAuthProvidersView(Interface):
    """OAuth providers view marker interface"""


class IOAuthUsersSearchResultsTable(ITable):
    """OAuth users search results table marker interface"""


class IOAuthUsersSearchView(Interface):
    """OAuth users search view marker interface"""
