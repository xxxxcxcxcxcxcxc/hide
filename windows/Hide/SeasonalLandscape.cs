using System.Windows;
using System.Windows.Media;
using System.Windows.Threading;

namespace Hide.Desktop;

// Match the Mac sidebar strip without animating the map or network state.
internal sealed class SeasonalLandscape : FrameworkElement
{
    private readonly DispatcherTimer clock = new() { Interval = TimeSpan.FromSeconds(1.0/15) };
    private double t;
    public SeasonalLandscape()
    {
        Height = 126;
        IsHitTestVisible = false;
        ClipToBounds = true;
        clock.Tick += (_, _) => {
            if (Window.GetWindow(this)?.IsActive == true && SystemParameters.ClientAreaAnimation)
            { t = Environment.TickCount64 / 1000.0; InvalidateVisual(); }
        };
        Loaded += (_,_) => { if (SystemParameters.ClientAreaAnimation) clock.Start(); };
        Unloaded += (_,_) => clock.Stop();
    }
    private static double Unit(int i) { double x=Math.Sin(i*124.42+7.1)*813.77;return x-Math.Floor(x); }

    protected override void OnRender(DrawingContext dc)
    {
        double w=ActualWidth;
        int month=DateTime.Now.Month;
        double Cycle(int i,double speed)=>(t*speed+Unit(i))%1;
        void Dot(double x,double y,double r,Brush brush) => dc.DrawEllipse(brush,null,new Point(x,y),r,r);
        void Stroke(double x,double y,double u,double v,Brush b,double width=1) => dc.DrawLine(new Pen(b,width),new Point(x,y),new Point(u,v));
        void Hill(double y,double crest,Brush brush) {
            var g=new StreamGeometry();
            using(var c=g.Open()) {
                c.BeginFigure(new Point(0,y),true,true);
                c.BezierTo(new Point(w*0.4,y+crest),new Point(w*0.65,y-crest),new Point(w,y),true,false);
                c.LineTo(new Point(w,126),true,false);c.LineTo(new Point(0,126),true,false);
            }
            dc.DrawGeometry(brush,null,g);
        }
        var sky=month switch { 3 or 4 or 5=>Colors.Turquoise,6 or 7 or 8=>Colors.Cyan,9 or 10 or 11=>Colors.Orange,_=>Colors.DodgerBlue };
        sky.A=90;
        dc.DrawRectangle(new LinearGradientBrush(Colors.Transparent,sky,90),null,new Rect(RenderSize));
        if(month is 12 or 1 or 2) {
            Dot(w*0.26,44,13,Brushes.LightBlue);Dot(w*0.26+5,40,12,Brushes.MidnightBlue);
            Hill(84,31,Brushes.SteelBlue);
            void Pine(double x,double h,bool lit) {
                var top=(lit?108:96)-h;
                for(int j=0;j<3;j++) {
                    double half=h*(0.18+j*0.06), y=top+j*h*0.25;
                    var g=new StreamGeometry();
                    using(var c=g.Open()) {
                        c.BeginFigure(new Point(x,y),true,true);
                        c.LineTo(new Point(x+half,y+h*0.49),true,false);
                        c.LineTo(new Point(x-half,y+h*0.49),true,false);
                    }
                    dc.DrawGeometry(Brushes.DarkSlateGray,null,g);
                    if(lit) for(int k=-2;k<=2;k++) {
                        dc.PushOpacity(0.7+0.3*Math.Sin(t*1.6+k*2+j));
                        Dot(x+k*half*0.34,y+h*0.38-k*k,1.5,(k+j)%2==0?Brushes.Gold:Brushes.Orange);
                        dc.Pop();
                    }
                }
                if(lit) Dot(x,top,3,Brushes.Gold);
            }
            for(int i=0;i<w/15;i++) Pine(Unit(i)*w,14+Unit(i+5)*27,false);
            Hill(94,-21,Brushes.LightBlue);Pine(w*0.69,62,true);Hill(107,18,Brushes.AliceBlue);
            for(int i=0;i<w/3;i++) {
                var y=Cycle(i,0.048+Unit(i+8)*0.07);
                Dot(w*Unit(i+14)+Math.Sin(t*0.7+i+y*4)*6,y*120,0.5+Unit(i+4),Brushes.White);
            }
        } else if(month<=5) {
            Hill(71,-18,Brushes.Teal);
            for(int i=0;i<w/17;i++) {
                double f=Cycle(i,0.23);
                dc.PushOpacity(0.55*(1-f));
                dc.DrawEllipse(null,new Pen(Brushes.White,1),new Point(w*Unit(i+17),78+Unit(i+11)*40),22*f,5*f);
                dc.Pop();
            }
            Stroke(0,67,w*0.6,33,Brushes.SaddleBrown,3);
            for(int i=0;i<16;i++) {
                double x=w*0.6*i/16,y=67-34.0*i/16,tip=y+(i%2==0?-1:1)*(5+Unit(i)*17);
                Stroke(x,y,x+11,tip,Brushes.SaddleBrown,2);
                for(int j=0;j<5;j++) Dot(x+11+Math.Cos(j*1.256)*4,tip+Math.Sin(j*1.256)*4,3.4,Brushes.Pink);
                Dot(x+11,tip,2,Brushes.Gold);
                double f=Cycle(i,0.09);Dot(x+f*54+Math.Sin(t+i)*4,tip+(92-tip)*f,2,Brushes.White);
            }
        } else if(month<=8) {
            double x=w*0.71;
            for(int i=0;i<12;i++) {
                double a=i*Math.PI/6+t*0.07;
                Stroke(x+22*Math.Cos(a),51+22*Math.Sin(a),x+28*Math.Cos(a),51+28*Math.Sin(a),Brushes.Gold,1.6);
            }
            Dot(x,51,16,Brushes.Gold);Hill(76,-34,Brushes.SeaGreen);Hill(90,38,Brushes.DarkGreen);Hill(108,-23,Brushes.DarkSlateGray);
            for(int i=0;i<w/1.7;i++) {
                double u=Unit(i)*w,v=u+Math.Sin(t*1.4+u/35)*4+Unit(i+4)*8-4,y=116-Unit(i+3)*22;
                Stroke(u,126,v,y,Brushes.ForestGreen,1.6);
                if(i%8==0)Dot(v,y,1.6,i%16==0?Brushes.Yellow:Brushes.White);
            }
        } else {
            Hill(91,23,Brushes.SaddleBrown);Hill(106,-22,Brushes.Black);
            for(int i=0;i<w/2.5;i++) {
                double y=Cycle(i,0.75+Unit(i+1)*0.42),x=Unit(i+41)*(w+22)-22*y;
                dc.PushOpacity(0.16);Stroke(x,y*120,x-1.6,y*120+9,Brushes.White);dc.Pop();
            }
            for(int i=0;i<w/11;i++) {
                double a=t*0.94+i*2;
                dc.PushTransform(new TranslateTransform(Unit(i+3)*w+Math.Sin(a)*13,Cycle(i,0.064+Unit(i+19)*0.09)*133-5));
                dc.PushTransform(new RotateTransform(Math.Sin(a)*75+34));
                dc.DrawEllipse(i%2==0?Brushes.Chocolate:Brushes.DarkOrange,null,new Point(),3.8,8);
                Stroke(0,-4,0,9,Brushes.SaddleBrown);dc.Pop();dc.Pop();
            }
        }
    }
}
