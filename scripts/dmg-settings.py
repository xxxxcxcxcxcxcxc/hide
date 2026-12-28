format = 'UDZO'
files = ['.build/packaged/Hide.app']
symlinks = {'Applications': '/Applications'}
icon = files[0] + '/Contents/Resources/HideAppIcon.icns'
background = '.build/installer/Background.tiff'
window_rect = ((180, 140), (680, 420))
icon_locations = {'Hide.app': (165, 225), 'Applications': (515, 225)}
icon_size = 108
text_size = 13
show_status_bar = show_toolbar = show_tab_view = show_pathbar = show_sidebar = False
default_view = 'icon-view'
include_icon_view_settings = True
include_list_view_settings = False
